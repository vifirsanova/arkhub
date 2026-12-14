#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let address = "127.0.0.1:8765";
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!("DEMO ONLY — use disposable secrets. Open http://{address} ; Ctrl-C to stop.");
    axum::serve(listener, sss_demo::web::app()).await?;
    Ok(())
}
