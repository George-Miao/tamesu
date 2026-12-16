use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
use compio::runtime::spawn_blocking;
use http::header::{ALLOW, CONTENT_TYPE, LOCATION};
use http::{HeaderValue, Method, Response, StatusCode};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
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

    pub(super) async fn serve(self: &Arc<Self>, method: Method, path: String) -> Response<Bytes> {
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
        let files = Arc::clone(self);
        let result = spawn_blocking(move || files.respond(&path, method == Method::HEAD)).await;
        match result {
            Ok(Ok(reply)) => reply,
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

    fn respond(&self, target: &str, head: bool) -> io::Result<Response<Bytes>> {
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
                file.rewind()?;
                let len = file.metadata()?.len();
                read_file(&mut *file, len, name, head)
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
                        return serve_entry(&dir, Path::new(part), head);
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
                        serve_entry(&dir, Path::new("index.html"), head)
                    }
                    Ok(_) => Ok(not_found()),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => listing(&dir, head),
                    Err(error) => Err(error),
                }
            }
        }
    }
}

fn serve_entry(dir: &Dir, name: &Path, head: bool) -> io::Result<Response<Bytes>> {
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
    read_file(file, metadata.len(), name, head)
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

fn read_file(file: impl Read, len: u64, path: &Path, head: bool) -> io::Result<Response<Bytes>> {
    if len > BODY_LIMIT as u64 {
        return Ok(too_large(head));
    }
    let mut body = Vec::new();
    if !head {
        // The file can grow after the metadata check.
        file.take(BODY_LIMIT as u64 + 1).read_to_end(&mut body)?;
        if body.len() > BODY_LIMIT {
            return Ok(too_large(head));
        }
    }
    let mime = mime_guess::from_path(path)
        .first_raw()
        .unwrap_or("application/octet-stream");
    Ok(content(mime, body))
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
            let reply = files.respond(url, false).unwrap();
            assert_eq!(reply.headers()[CONTENT_TYPE], "text/plain");
            assert_eq!(reply.body(), "public");
        }
        assert_eq!(
            files.respond("/secret", false).unwrap().status(),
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
            let get = files.respond(url, false).unwrap();
            assert_eq!(get.status(), StatusCode::OK);
            assert_eq!(get.body().len(), BODY_LIMIT);
            let head = files.respond(url, true).unwrap();
            assert_eq!(head.status(), StatusCode::OK);
            assert!(head.body().is_empty());
        }

        file.set_len(BODY_LIMIT as u64 + 1).unwrap();
        for (files, url) in targets {
            let head = files.respond(url, true).unwrap();
            assert_eq!(head.status(), StatusCode::PAYLOAD_TOO_LARGE);
            assert!(head.body().is_empty());
            let get = files.respond(url, false).unwrap();
            assert_eq!(get.status(), StatusCode::PAYLOAD_TOO_LARGE);
            assert!(!get.body().is_empty());
        }
    }

    #[test]
    fn oversized_files_are_not_read_unless_the_size_is_stale() {
        let mut file = tempfile::tempfile().unwrap();
        let path = Path::new("file");
        let before = file.metadata().unwrap().len();
        file.set_len(BODY_LIMIT as u64 + 2).unwrap();
        let after = file.metadata().unwrap().len();

        let reply = read_file(&mut file, after, path, false).unwrap();
        assert_eq!(reply.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(file.stream_position().unwrap(), 0);

        let reply = read_file(&mut file, before, path, false).unwrap();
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
        assert!(serve_entry(&dir, index, false).is_err());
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
        let reply = files.respond("/", false).unwrap();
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
        let reply = files.respond("/my%20files?tag=a+b&tag=%2F", false).unwrap();
        assert_eq!(reply.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(reply.headers()[LOCATION], "./my%20files/?tag=a+b&tag=%2F");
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
        let reply = files.serve(Method::GET, "/".into()).await;
        assert_eq!(reply.body(), "home");
        for path in [
            "/../private",
            "/%2e%2e/private",
            "/..%2fprivate",
            "/%2eenv",
            "/outside/private",
            "/missing",
        ] {
            let reply = files.serve(Method::GET, path.into()).await;
            assert_eq!(reply.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }
}
