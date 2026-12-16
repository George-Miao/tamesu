use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
use compio::runtime::spawn_blocking;
use http::header::{
    ACCEPT_RANGES, ALLOW, CACHE_CONTROL, CONTENT_RANGE, CONTENT_TYPE, ETAG, IF_NONE_MATCH,
    IF_RANGE, LOCATION, RANGE,
};
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use sha2::{Digest, Sha256};
use snafu::{ResultExt, Snafu};
use tamesu_core::wire::BODY_LIMIT;

use crate::failure;

#[derive(Debug, Snafu)]
pub(super) enum Error {
    #[snafu(display("Cannot open {}", path.display()))]
    Open { path: PathBuf, source: io::Error },

    #[snafu(display("Specify a regular file or directory"))]
    Unsupported,
}

#[derive(Clone, Copy)]
enum Fetch {
    Head,
    Full,
    Span { start: u64, end: u64 },
    Suffix(u64),
}

impl Fetch {
    fn get(headers: &HeaderMap) -> Self {
        // We don't send multipart bodies.
        let mut values = headers.get_all(RANGE).iter();
        let Some(value) = values.next() else {
            return Self::Full;
        };
        if values.next().is_some() {
            return Self::Full;
        }
        value
            .to_str()
            .ok()
            .and_then(Self::parse)
            .unwrap_or(Self::Full)
    }

    fn parse(value: &str) -> Option<Self> {
        fn number(s: &str) -> Option<u64> {
            // Decimal offsets have no protocol size limit. Any value above
            // u64::MAX is already beyond the end of every file we can serve.
            if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            Some(s.parse().unwrap_or(u64::MAX))
        }

        let (unit, range) = value.split_once('=')?;
        if !unit.eq_ignore_ascii_case("bytes") {
            return None;
        }
        let (start, end) = range.split_once('-')?;
        if start.is_empty() {
            return Some(Self::Suffix(number(end)?));
        }
        let start = number(start)?;
        let end = if end.is_empty() {
            u64::MAX
        } else {
            number(end)?
        };
        (start <= end).then_some(Self::Span { start, end })
    }

    fn range(self, len: u64) -> Option<Range<u64>> {
        match self {
            Self::Head | Self::Full => None,
            Self::Span { start, end } => Some(start..end.saturating_add(1).min(len)),
            Self::Suffix(n) => Some(len.saturating_sub(n)..len),
        }
    }
}

pub(super) enum Files {
    Single { path: PathBuf, file: Mutex<File> },
    Directory(Dir),
}

impl Files {
    pub(super) fn open(path: &Path) -> Result<Self, Error> {
        let metadata = path.metadata().context(OpenSnafu { path })?;
        if metadata.is_dir() {
            let dir =
                Dir::open_ambient_dir(path, ambient_authority()).context(OpenSnafu { path })?;
            return Ok(Self::Directory(dir));
        }
        if !metadata.is_file() {
            return UnsupportedSnafu.fail();
        }
        let mut options = File::options();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = options.read(true).open(path).context(OpenSnafu { path })?;
        if !file.metadata().context(OpenSnafu { path })?.is_file() {
            return UnsupportedSnafu.fail();
        }
        Ok(Self::Single {
            path: path.to_owned(),
            file: Mutex::new(file),
        })
    }

    pub(super) async fn serve(
        self: &Arc<Self>,
        method: Method,
        path: String,
        headers: &HeaderMap,
    ) -> Response<Bytes> {
        if method != Method::GET && method != Method::HEAD {
            let mut reply = failure(
                StatusCode::METHOD_NOT_ALLOWED,
                "Only GET and HEAD are supported",
            );
            reply
                .headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            return reply;
        }
        let requested = if method == Method::HEAD {
            Fetch::Head
        } else {
            Fetch::get(headers)
        };
        // Conditional ranges must be cut from the very bytes we validate.
        // Ordinary ranges still seek directly and HEAD needs no file read.
        let fetch = if headers.contains_key(IF_NONE_MATCH)
            || (method == Method::GET && headers.contains_key(IF_RANGE))
        {
            Fetch::Full
        } else {
            requested
        };
        let files = Arc::clone(self);
        let result = spawn_blocking(move || {
            let mut reply = files.respond(&path, fetch)?;
            if reply.status().is_success() {
                reply
                    .headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static("private, no-cache"));
                if matches!(fetch, Fetch::Full) {
                    let tag = format!("\"{:x}\"", Sha256::digest(reply.body()));
                    reply.headers_mut().insert(
                        ETAG,
                        HeaderValue::try_from(tag).expect("quoted hex is a valid ETag"),
                    );
                }
            }
            Ok::<_, io::Error>(reply)
        })
        .await;
        match result {
            Ok(Ok(mut reply)) => {
                revalidate(&mut reply, requested, headers);
                reply
            }
            Ok(Err(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::NotADirectory
                        | io::ErrorKind::PermissionDenied
                ) =>
            {
                not_found()
            }
            Ok(Err(error)) => {
                eprintln!("Cannot serve file: {error}");
                failure(StatusCode::INTERNAL_SERVER_ERROR, "Cannot read file")
            }
            Err(_) => failure(StatusCode::INTERNAL_SERVER_ERROR, "File task failed"),
        }
    }

    fn respond(&self, target: &str, fetch: Fetch) -> io::Result<Response<Bytes>> {
        let (path, query) = target.split_at(target.find('?').unwrap_or(target.len()));
        let Some(relative) = relative_path(path) else {
            return Ok(not_found());
        };
        match self {
            Self::Single { path: name, file } => {
                if path != "/"
                    && (path.ends_with('/') || Some(relative.as_os_str()) != name.file_name())
                {
                    return Ok(not_found());
                }
                let mut file = file.lock().expect("File reads do not panic");
                if matches!(fetch, Fetch::Full) {
                    file.rewind()?;
                }
                let len = file.metadata()?.len();
                read_file(&mut *file, len, name, fetch)
            }
            Self::Directory(root) => {
                // Open each directory relative to its parent. The OS handle,
                // not a path prefix check, confines lookups to the selected
                // tree.
                let mut dir = root.try_clone()?;
                let mut parts = relative.iter().peekable();
                while let Some(part) = parts.next() {
                    let kind = dir.symlink_metadata(part)?.file_type();
                    if kind.is_dir() {
                        dir = dir.open_dir_nofollow(part)?;
                    } else if kind.is_file() && parts.peek().is_none() && !path.ends_with('/') {
                        return serve_entry(&dir, Path::new(part), fetch);
                    } else {
                        return Ok(not_found());
                    }
                }
                if !path.ends_with('/')
                    && let Some(name) = relative.file_name().and_then(|n| n.to_str())
                {
                    let name = utf8_percent_encode(name, NON_ALPHANUMERIC);
                    let Ok(location) = HeaderValue::try_from(format!("./{name}/{query}")) else {
                        return Ok(not_found());
                    };
                    let mut response = failure(StatusCode::PERMANENT_REDIRECT, "");
                    response.headers_mut().insert(LOCATION, location);
                    return Ok(response);
                }
                match dir.symlink_metadata("index.html") {
                    Ok(metadata) if metadata.is_file() => {
                        serve_entry(&dir, Path::new("index.html"), fetch)
                    }
                    Ok(_) => Ok(not_found()),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        listing(&dir, matches!(fetch, Fetch::Head))
                    }
                    Err(error) => Err(error),
                }
            }
        }
    }
}

fn serve_entry(dir: &Dir, name: &Path, fetch: Fetch) -> io::Result<Response<Bytes>> {
    // An entry can change after the metadata check. Do not follow a new
    // symlink or wait for a writer if a pipe replaces the file.
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = dir.open_with(name, &options)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Ok(not_found());
    }
    read_file(file, metadata.len(), name, fetch)
}

fn relative_path(path: &str) -> Option<PathBuf> {
    let mut result = PathBuf::new();
    for segment in path.strip_prefix('/')?.split('/').filter(|s| !s.is_empty()) {
        let name = percent_decode_str(segment).decode_utf8().ok()?;
        if name.starts_with('.') || name.contains(['/', '\\', '\0', ':']) {
            return None;
        }
        result.push(name.as_ref());
    }
    Some(result)
}

fn not_found() -> Response<Bytes> {
    failure(StatusCode::NOT_FOUND, "File not found")
}

fn too_large(head: bool) -> Response<Bytes> {
    let message = if head {
        ""
    } else {
        "File or directory listing exceeds 8 MiB"
    };
    failure(StatusCode::PAYLOAD_TOO_LARGE, message)
}

fn revalidate(reply: &mut Response<Bytes>, requested: Fetch, headers: &HeaderMap) {
    if let Some(tag) = reply.headers().get(ETAG) {
        let unchanged = headers.get_all(IF_NONE_MATCH).iter().any(|field| {
            let field = field.as_bytes().trim_ascii();
            // Our quoted hex tags contain no commas. A comma inside another
            // opaque tag cannot produce a complete quoted match.
            field == b"*"
                || field.split(|&b| b == b',').any(|item| {
                    let item = item.trim_ascii();
                    item.strip_prefix(b"W/").unwrap_or(item) == tag.as_bytes()
                })
        });
        if unchanged {
            *reply.status_mut() = StatusCode::NOT_MODIFIED;
            *reply.body_mut() = Bytes::new();
            return;
        }

        let len = reply.body().len() as u64;
        if let Some(range) = requested.range(len)
            && reply.headers().contains_key(ACCEPT_RANGES)
        {
            let mut validators = headers.get_all(IF_RANGE).iter();
            if let Some(value) = validators.next()
                && (value.as_bytes().trim_ascii() != tag.as_bytes() || validators.next().is_some())
            {
                return;
            }
            set_range(reply, &range, len);
            *reply.body_mut() = if range.is_empty() {
                Bytes::new()
            } else {
                reply.body().slice(range.start as usize..range.end as usize)
            };
        }
    }
    if matches!(requested, Fetch::Head) {
        *reply.body_mut() = Bytes::new();
    }
}

fn set_range(reply: &mut Response<Bytes>, range: &Range<u64>, len: u64) {
    let description = if range.is_empty() {
        *reply.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
        format!("bytes */{len}")
    } else {
        *reply.status_mut() = StatusCode::PARTIAL_CONTENT;
        format!("bytes {}-{}/{len}", range.start, range.end - 1)
    };
    reply.headers_mut().insert(
        CONTENT_RANGE,
        HeaderValue::try_from(description).expect("Byte offsets are valid header values"),
    );
}

fn read_file(
    mut file: impl Read + Seek,
    len: u64,
    path: &Path,
    fetch: Fetch,
) -> io::Result<Response<Bytes>> {
    let head = matches!(fetch, Fetch::Head);
    if len > BODY_LIMIT as u64 {
        return Ok(too_large(head));
    }

    let mime = mime_guess::from_path(path)
        .first_raw()
        .unwrap_or("application/octet-stream");
    let mut reply = content(mime, Bytes::new());
    reply
        .headers_mut()
        .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Some(range) = fetch.range(len) {
        set_range(&mut reply, &range, len);
        if !range.is_empty() {
            file.seek(SeekFrom::Start(range.start))?;
            let mut body = vec![0; (range.end - range.start) as usize];
            file.read_exact(&mut body)?;
            *reply.body_mut() = body.into();
        }
    } else if !head {
        let mut body = Vec::new();
        // The file can grow after the metadata check.
        file.take(BODY_LIMIT as u64 + 1).read_to_end(&mut body)?;
        if body.len() > BODY_LIMIT {
            return Ok(too_large(head));
        }
        *reply.body_mut() = body.into();
    }
    Ok(reply)
}

fn content(mime: &'static str, body: impl Into<Bytes>) -> Response<Bytes> {
    let mut response = Response::new(body.into());
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(mime));
    response
}

fn listing(dir: &Dir, head: bool) -> io::Result<Response<Bytes>> {
    use std::fmt::Write;

    const HTML: &str = "text/html; charset=utf-8";
    if head {
        return Ok(content(HTML, Bytes::new()));
    }
    let mut html =
        String::from("<!doctype html><meta charset=utf-8><title>Files</title><h1>Files</h1><ul>");
    for entry in dir.entries()? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let kind = entry.file_type()?;
        if name.starts_with('.') || name.contains(['\\', ':']) || !(kind.is_file() || kind.is_dir())
        {
            continue;
        }
        let href = utf8_percent_encode(&name, NON_ALPHANUMERIC);
        let suffix = if kind.is_dir() { "/" } else { "" };
        write!(html, "<li><a href=\"./{href}{suffix}\">").expect("Writing to a string cannot fail");
        push_label(&mut html, &name);
        html.push_str(suffix);
        html.push_str("</a></li>");
        if html.len() + 5 > BODY_LIMIT {
            return Ok(too_large(head));
        }
    }
    html.push_str("</ul>");
    Ok(content(HTML, html))
}

fn push_label(html: &mut String, name: &str) {
    let mut start = 0;
    for (i, byte) in name.bytes().enumerate() {
        let entity = match byte {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            _ => continue,
        };
        // Only ASCII matches, so both sides are UTF-8 boundaries.
        html.push_str(&name[start..i]);
        html.push_str(entity);
        start = i + 1;
    }
    html.push_str(&name[start..]);
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn a_shared_file_does_not_expose_its_neighbors() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("my file.txt");
        fs::write(&path, b"public").unwrap();
        fs::write(root.path().join("secret"), b"private").unwrap();
        let files = Files::open(&path).unwrap();
        for url in ["/", "/my%20file.txt?download=1"] {
            let reply = files.respond(url, Fetch::Full).unwrap();
            assert_eq!(reply.headers()[CONTENT_TYPE], "text/plain");
            assert_eq!(reply.body(), "public");
        }
        assert_eq!(
            files.respond("/secret", Fetch::Full).unwrap().status(),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn file_size_limits_apply_to_get_and_head_after_opening() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("file");
        let file = File::create(&path).unwrap();
        file.set_len(BODY_LIMIT as u64).unwrap();
        let single = Files::open(&path).unwrap();
        let directory = Files::open(root.path()).unwrap();
        let targets = [(&single, "/"), (&directory, "/file")];

        for (files, url) in targets {
            let get = files.respond(url, Fetch::Full).unwrap();
            assert_eq!(get.status(), StatusCode::OK);
            assert_eq!(get.body().len(), BODY_LIMIT);
            let head = files.respond(url, Fetch::Head).unwrap();
            assert_eq!(head.status(), StatusCode::OK);
            assert!(head.body().is_empty());
        }

        file.set_len(BODY_LIMIT as u64 + 1).unwrap();
        for (files, url) in targets {
            let head = files.respond(url, Fetch::Head).unwrap();
            assert_eq!(head.status(), StatusCode::PAYLOAD_TOO_LARGE);
            assert!(head.body().is_empty());
            let get = files.respond(url, Fetch::Full).unwrap();
            assert_eq!(get.status(), StatusCode::PAYLOAD_TOO_LARGE);
            assert!(!get.body().is_empty());
            let partial = files.respond(url, Fetch::Suffix(1)).unwrap();
            assert_eq!(partial.status(), StatusCode::PAYLOAD_TOO_LARGE);
        }
    }

    #[test]
    fn oversized_files_are_not_read_unless_the_size_is_stale() {
        let mut file = tempfile::tempfile().unwrap();
        let path = Path::new("file");
        let before = file.metadata().unwrap().len();
        file.set_len(BODY_LIMIT as u64 + 2).unwrap();
        let after = file.metadata().unwrap().len();

        let reply = read_file(&mut file, after, path, Fetch::Full).unwrap();
        assert_eq!(reply.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(file.stream_position().unwrap(), 0);

        let reply = read_file(&mut file, before, path, Fetch::Full).unwrap();
        assert_eq!(reply.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(file.stream_position().unwrap(), BODY_LIMIT as u64 + 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_replaced_index_cannot_expose_hidden_content() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(".env"), b"private").unwrap();
        let index = Path::new("index.html");
        std::os::unix::fs::symlink(".env", root.path().join(index)).unwrap();
        let dir = Dir::open_ambient_dir(root.path(), ambient_authority()).unwrap();
        assert!(serve_entry(&dir, index, Fetch::Full).is_err());
    }

    #[test]
    fn directory_listing_escapes_labels_separately_from_links() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("plain.txt"), b"").unwrap();
        fs::write(root.path().join("雪&amp;山"), b"").unwrap();
        fs::create_dir(root.path().join("a&b")).unwrap();
        #[cfg(unix)]
        fs::write(root.path().join("<&>"), b"").unwrap();

        let files = Files::open(root.path()).unwrap();
        let reply = files.respond("/", Fetch::Full).unwrap();
        let html = std::str::from_utf8(reply.body()).unwrap();
        assert!(html.contains(r#"<li><a href="./plain%2Etxt">plain.txt</a></li>"#));
        assert!(
            html.contains(r#"<li><a href="./%E9%9B%AA%26amp%3B%E5%B1%B1">雪&amp;amp;山</a></li>"#)
        );
        assert!(html.contains(r#"<li><a href="./a%26b/">a&amp;b/</a></li>"#));
        #[cfg(unix)]
        assert!(html.contains(r#"<li><a href="./%3C%26%3E">&lt;&amp;&gt;</a></li>"#));
    }

    #[test]
    fn directory_redirect_preserves_the_query() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("my files")).unwrap();
        let files = Files::open(root.path()).unwrap();
        let reply = files
            .respond("/my%20files?tag=a+b&tag=%2F", Fetch::Full)
            .unwrap();
        assert_eq!(reply.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(reply.headers()[LOCATION], "./my%20files/?tag=a+b&tag=%2F");
    }

    #[compio::test]
    async fn file_ranges_seek_on_every_request_and_preserve_full_reads() {
        let root = tempfile::tempdir().unwrap();
        let index = root.path().join("index.html");
        fs::write(&index, b"abcdef").unwrap();
        let single = Arc::new(Files::open(&index).unwrap());
        let dir = Arc::new(Files::open(root.path()).unwrap());
        for (files, path) in [(&single, "/"), (&dir, "/index.html"), (&dir, "/")] {
            let mut headers = HeaderMap::new();
            for (range, data, bounds) in [
                ("bytes=-2", "ef", "4-5"),
                ("bytes=0-0", "a", "0-0"),
                ("bytes=2-", "cdef", "2-5"),
                ("Bytes=1-99", "bcdef", "1-5"),
                ("bytes=-999999999999999999999", "abcdef", "0-5"),
            ] {
                headers.insert(RANGE, HeaderValue::from_static(range));
                let reply = files.serve(Method::GET, path.into(), &headers).await;
                assert_eq!(reply.status(), StatusCode::PARTIAL_CONTENT);
                assert_eq!(reply.headers()[CONTENT_TYPE], "text/html");
                assert_eq!(reply.headers()[CONTENT_RANGE], format!("bytes {bounds}/6"));
                assert_eq!(reply.body(), data);
            }
            let head = files.serve(Method::HEAD, path.into(), &headers).await;
            assert_eq!(head.status(), StatusCode::OK);
            assert!(head.body().is_empty());
            assert_eq!(head.headers()[ACCEPT_RANGES], "bytes");
            assert!(!head.headers().contains_key(CONTENT_RANGE));
            headers.insert(IF_RANGE, HeaderValue::from_static("\"unknown\""));
            let full = files.serve(Method::GET, path.into(), &headers).await;
            assert_eq!(full.status(), StatusCode::OK);
            assert_eq!(full.body(), "abcdef");
        }
    }

    #[compio::test]
    async fn revalidate_the_content_before_applying_a_range() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("index.html");
        fs::write(&path, b"abcdef").unwrap();
        let files = Arc::new(Files::open(root.path()).unwrap());
        let mut headers = HeaderMap::new();
        let first = files.serve(Method::GET, "/".into(), &headers).await;
        let tag = &first.headers()[ETAG];
        assert_eq!(first.headers()[CACHE_CONTROL], "private, no-cache");

        headers.insert(RANGE, HeaderValue::from_static("bytes=1-3"));
        headers.insert(IF_RANGE, tag.clone());
        let part = files.serve(Method::GET, "/".into(), &headers).await;
        assert_eq!(part.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(part.headers()[CONTENT_RANGE], "bytes 1-3/6");
        assert_eq!(part.body(), "bcd");

        let weak = format!("W/{}", tag.to_str().unwrap());
        headers.insert(IF_RANGE, weak.parse().unwrap());
        let full = files.serve(Method::GET, "/".into(), &headers).await;
        assert_eq!(full.status(), StatusCode::OK);
        assert_eq!(full.body(), "abcdef");

        headers.insert(IF_NONE_MATCH, HeaderValue::from_static("\"other,*,tag\""));
        headers.append(IF_NONE_MATCH, format!("\"old\", {weak}").parse().unwrap());
        for method in [Method::GET, Method::HEAD] {
            let reply = files.serve(method, "/".into(), &headers).await;
            assert_eq!(reply.status(), StatusCode::NOT_MODIFIED);
            assert_eq!(reply.headers()[ETAG], tag);
            assert!(!reply.headers().contains_key(CONTENT_RANGE));
            assert!(reply.body().is_empty());
        }

        fs::write(path, b"ABCDEF").unwrap();
        headers.insert(IF_RANGE, tag.clone());
        let changed = files.serve(Method::GET, "/".into(), &headers).await;
        assert_eq!(changed.status(), StatusCode::OK);
        assert_ne!(changed.headers()[ETAG], tag);
        assert_eq!(changed.body(), "ABCDEF");

        headers.remove(IF_RANGE);
        let part = files.serve(Method::GET, "/".into(), &headers).await;
        assert_eq!(part.body(), "BCD");
        headers.insert(IF_NONE_MATCH, HeaderValue::from_static("*"));
        let missing = files.serve(Method::GET, "/missing".into(), &headers).await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let present = files.serve(Method::GET, "/".into(), &headers).await;
        assert_eq!(present.status(), StatusCode::NOT_MODIFIED);
    }

    #[test]
    fn distinguish_unsatisfiable_ranges_from_ignored_headers() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("empty"), b"").unwrap();
        fs::write(root.path().join("text"), b"abc").unwrap();
        let dir = Files::open(root.path()).unwrap();
        let mut headers = HeaderMap::new();
        for (path, range, len) in [
            ("/text", "bytes=3-", 3),
            ("/text", "bytes=-0", 3),
            ("/empty", "bytes=0-0", 0),
        ] {
            headers.insert(RANGE, HeaderValue::from_static(range));
            let reply = dir.respond(path, Fetch::get(&headers)).unwrap();
            assert_eq!(reply.status(), StatusCode::RANGE_NOT_SATISFIABLE);
            assert_eq!(reply.headers()[CONTENT_RANGE], format!("bytes */{len}"));
            assert!(reply.body().is_empty());
        }
        for value in [
            "items=1-2",
            "bytes=2-1",
            "bytes=0-0,2-2",
            "bytes=+1-",
            "bytes=-",
        ] {
            headers.insert(RANGE, HeaderValue::from_static(value));
            let reply = dir.respond("/text", Fetch::get(&headers)).unwrap();
            assert_eq!(reply.status(), StatusCode::OK);
            assert_eq!(reply.body(), "abc");
        }
    }

    #[compio::test]
    async fn directory_requests_stay_under_the_selected_root() {
        let root = tempfile::tempdir().unwrap();
        let public = root.path().join("public");
        fs::create_dir(&public).unwrap();
        fs::write(root.path().join("private"), b"secret").unwrap();
        fs::write(public.join(".env"), b"secret").unwrap();
        fs::write(public.join("index.html"), b"home").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.path(), public.join("outside")).unwrap();

        let files = Arc::new(Files::open(&public).unwrap());
        let headers = HeaderMap::new();
        let reply = files.serve(Method::GET, "/".into(), &headers).await;
        assert_eq!(reply.body(), "home");
        for path in [
            "/../private",
            "/%2e%2e/private",
            "/..%2fprivate",
            "/%2eenv",
            "/outside/private",
            "/missing",
        ] {
            let reply = files.serve(Method::GET, path.into(), &headers).await;
            assert_eq!(reply.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }
}
