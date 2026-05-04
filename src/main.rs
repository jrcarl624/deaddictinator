use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream}
};

fn is_blocked_domain(blocked_domains: Arc<Vec<String>>, host: &str) -> bool {
    let host = host.trim_end_matches('.');
    blocked_domains
        .iter()
        .any(|d| host == d || host.ends_with(&format!(".{}", d)))
}

async fn shutdown_system() {
    #[cfg(target_os = "linux")]
    tokio::process::Command::new("shutdown")
        .args(["-h", "now"])
        .spawn()
        .ok();
    #[cfg(target_os = "windows")]
    tokio::process::Command::new("shutdown")
        .args(["/s", "/t", "0"])
        .spawn()
        .ok();
    #[cfg(target_os = "macos")]
    tokio::process::Command::new("shutdown")
        .args(["-h", "now"])
        .spawn()
        .ok();
}


async fn handle_socks4(mut client: TcpStream, blocked_domains: Arc<Vec<String>>) -> tokio::io::Result<()> {
    // Already consumed VER byte (0x04) by caller
    let cmd = client.read_u8().await?;
    if cmd != 0x01 {
        // Only CONNECT supported
        client.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }

    let port = client.read_u16().await?; // gets the port 
    let ip_bytes: [u8; 4] = {
        // extracts the ip into an fixed size array
        let mut b = [0u8; 4];
        client.read_exact(&mut b).await?; // 
        b
    };

    // Read null-terminated user ID
    loop {
        // Skips the user id
        let b = client.read_u8().await?;
        if b == 0 {
            break;
        }
    }

    // SOCKS4a: IP 0.0.0.x means domain follows
    let host = if ip_bytes[0] == 0 && ip_bytes[1] == 0 && ip_bytes[2] == 0 && ip_bytes[3] != 0 {
        let mut domain = Vec::new();
        loop {
            let b = client.read_u8().await?;
            if b == 0 {
                break;
            }
            domain.push(b);
        }
        String::from_utf8_lossy(&domain).into_owned()
    } else {
        Ipv4Addr::from(ip_bytes).to_string()
    };

    println!("SOCKS4: CONNECT {}:{}", host, port);

    if is_blocked_domain(blocked_domains, &host) {
        client.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await?;
        shutdown_system().await;

        return Ok(());
    }

    let target = format!("{}:{}", host, port);
    match TcpStream::connect(&target).await {
        Ok(server) => {
            // Grant
            client.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]).await?;
            relay(client, server).await;
        }
        Err(_) => {
            client.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await?;
        }
    }
    Ok(())
}


async fn handle_socks5(mut client: TcpStream, blocked_domains: Arc<Vec<String>>) -> tokio::io::Result<()> {
    // Already consumed VER byte (0x05) by caller
    let nmethods = client.read_u8().await? as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?; // Reads into the buffer above 

    // No-auth only
    client.write_all(&[0x05, 0x00]).await?; // Lets the client know that there is no auth 

    // Request
    let _ver = client.read_u8().await?; // gets the version 
    let cmd = client.read_u8().await?; // gets the socks command 
    let _rsv = client.read_u8().await?; // gets the reserved byte that should be 0 
    let addr_ty = client.read_u8().await?;

    let host = match addr_ty {
        0x01 => {
            // IPv4
            let mut b = [0u8; 4];
            client.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            // Domain
            let len = client.read_u8().await? as usize;
            let mut b = vec![0u8; len];
            client.read_exact(&mut b).await?;
            String::from_utf8_lossy(&b).into_owned()
        }
        0x04 => {
            // IPv6
            let mut b = [0u8; 16];
            client.read_exact(&mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        _ => return Ok(()),
    };

    let port = client.read_u16().await?;

    println!("SOCKS5: CONNECT {}:{}", host, port);

    if cmd != 0x01 {
        client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    }

    if is_blocked_domain(blocked_domains, &host) {
        client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        shutdown_system().await;
        return Ok(());
    }

    let target = format!("{}:{}", host, port);
    match TcpStream::connect(&target).await {
        Ok(server) => {
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            relay(client, server).await;
        }
        Err(_) => {
            client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
        }
    }
    Ok(())
}


async fn relay(client: TcpStream, server: TcpStream) {
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut sr, mut sw) = tokio::io::split(server);
    tokio::select! {
        _ = tokio::io::copy(&mut cr, &mut sw) => {}
        _ = tokio::io::copy(&mut sr, &mut cw) => {}
    }
}


async fn handle(mut client: TcpStream, addr: SocketAddr, blocked_domains: Arc<Vec<String>>) {
    let ver = match client.read_u8().await {
        Ok(v) => v,
        Err(_) => return,
    };
    println!("SOCKS: Connection on {} ver={:#x}", addr, ver);
    let _ = match ver {
        0x04 => handle_socks4(client, blocked_domains).await,
        0x05 => handle_socks5(client, blocked_domains).await,
        _ => {
            eprintln!("SOCKS Error: Unknown version {:#x}", ver);
            Ok(())
        }
    };
}

#[tokio::main]
async fn main() -> tokio::io::Result<()> {

    const DEFAULT_ADDRESS: &str = "127.0.0.1:1080";
    const BLOCKED_DOMAINS_VAR:&str = "BLOCKED_DOMAINS";
    const BIND_ADDR_VAR:&str = "BIND_ADDR";
    
    let blocked_domains = Arc::new( 
        std::env::var(BLOCKED_DOMAINS_VAR)
            .unwrap_or_else(
                |_| panic!("Expected the environment variable `{BLOCKED_DOMAINS_VAR}`, example: \"openai.com,anthropic.com,claude.ai,chat.openai.com,gemini.google.com,bard.google.com,copilot.microsoft.com,huggingface.co,perplexity.ai,mistral.ai,together.ai,replicate.com,groq.com,cohere.com,stability.ai\"")
            )   
            .split(',')
            .map(ToString::to_string)
            .collect::<Vec<String>>()
    );

    let bind_addr =  match std::env::var(BIND_ADDR_VAR) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Issue fetching `{BIND_ADDR_VAR}`, Error: {e}, defaulting to {DEFAULT_ADDRESS}");
            DEFAULT_ADDRESS.to_string()
        }
    };

    let listener = TcpListener::bind(&bind_addr).await?;
    println!("Listening on {bind_addr} (SOCKS4/4a + SOCKS5)");

    loop {
        let (stream, addr) = listener.accept().await?;
        tokio::spawn(handle(stream, addr, blocked_domains.clone()));
    }
}
