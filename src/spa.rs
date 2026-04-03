use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

#[cfg(feature = "embed-frontend")]
#[derive(rust_embed::Embed)]
#[folder = "frontend/dist/"]
struct Assets;

/// Serve the SPA. In production (embed-frontend feature), serves embedded static files
/// and falls back to index.html for client-side routing. In dev mode, returns 404
/// (Vite dev server handles the frontend).
pub async fn serve_spa(uri: axum::http::Uri) -> Response {
    #[cfg(feature = "embed-frontend")]
    {
        let path = uri.path().trim_start_matches('/');

        // Try to serve the exact file
        if let Some(file) = Assets::get(path) {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, mime.as_ref())],
                file.data,
            )
                .into_response();
        }

        // SPA fallback: serve index.html for all unmatched routes
        if let Some(index) = Assets::get("index.html") {
            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/html")],
                index.data,
            )
                .into_response();
        }

        StatusCode::NOT_FOUND.into_response()
    }

    #[cfg(not(feature = "embed-frontend"))]
    {
        let _ = uri;
        StatusCode::NOT_FOUND.into_response()
    }
}
