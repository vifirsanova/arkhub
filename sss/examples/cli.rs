//! Manual demonstration only: arguments and stdout expose secret material.
use std::{env, process::ExitCode};
use sss::{Share, reconstruct, split};
use zeroize::Zeroizing;

fn value<'a>(args: &'a [String], flag: &str) -> Result<&'a str,String> {
    args.windows(2).find(|w| w[0]==flag).map(|w| w[1].as_str()).ok_or_else(||format!("missing {flag}"))
}
fn parse_hex(s: &str) -> Result<Zeroizing<Vec<u8>>,String> {
    let b=s.as_bytes(); if b.len()%2 != 0 {return Err("odd hex length".into());}
    let mut out=Zeroizing::new(Vec::with_capacity(b.len()/2));
    for pair in b.chunks_exact(2) {
        let digit=|c:u8| -> Option<u8> {match c {b'0'..=b'9'=>Some(c-b'0'), b'a'..=b'f'=>Some(c-b'a'+10),b'A'..=b'F'=>Some(c-b'A'+10),_=>None}};
        let hi=digit(pair[0]).ok_or("invalid hex")?; let lo=digit(pair[1]).ok_or("invalid hex")?; out.push(hi*16+lo);
    }
    Ok(out)
}
fn run() -> Result<(),String> {
    let args:Vec<String>=env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("split") => {
            let n=value(&args,"--n")?.parse().map_err(|_|"invalid n")?;
            let k=value(&args,"--k")?.parse().map_err(|_|"invalid k")?;
            let shares=split(value(&args,"--secret")?.as_bytes(),k,n,&mut rand::rng()).map_err(|e| e.to_string())?;
            for s in shares { print!("{}:",s.index()); for b in s.data() {print!("{b:02x}");} println!(); }
            Ok(())
        }
        Some("reconstruct") => {
            let k=value(&args,"--k")?.parse().map_err(|_|"invalid k")?;
            let shares:Result<Vec<_>,String>=value(&args,"--shares")?.split(',').map(|s| {
                let (i,h)=s.split_once(':').ok_or("expected index:hex")?;
                let i=i.parse().map_err(|_|"invalid index")?;
                let mut data=parse_hex(h)?;
                Share::from_parts(i,std::mem::take(&mut *data),k).map_err(|e| e.to_string())
            }).collect();
            let result=reconstruct(&shares?).map_err(|e| e.to_string())?;
            println!("{}",std::str::from_utf8(&result).map_err(|_|"secret is not UTF-8")?);
            Ok(())
        }
        _ => Err("usage: cli split --n N --k K --secret TEXT | cli reconstruct --k K --shares INDEX:HEX,...".into())
    }
}
fn main() -> ExitCode {match run(){Ok(())=>ExitCode::SUCCESS,Err(e)=>{eprintln!("error: {e}"); ExitCode::FAILURE}}}
