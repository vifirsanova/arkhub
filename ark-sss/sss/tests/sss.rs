use sss::{Share, SssError as E, split, reconstruct, validate};

fn make() -> Vec<Share> { split(b"test secret",3,5,&mut rand::rng()).unwrap() }
fn copy(s: &Share) -> Share { Share::from_parts(s.index(),s.data().to_vec(),s.threshold()).unwrap() }
#[test] fn happy() { let s=make(); assert_eq!(&**reconstruct(&s[..3]).unwrap(), b"test secret"); assert_eq!(s.len(),5); for (i,x) in s.iter().enumerate() {assert_eq!(x.index() as usize,i+1); assert_eq!(x.data().len(),11);} }
#[test] fn not_enough() {let s=make(); assert_eq!(reconstruct(&s[..2]).unwrap_err(),E::InsufficientShares); assert_eq!(reconstruct(&[]).unwrap_err(),E::InsufficientShares);}
#[test] fn duplicate() {let s=make(); let a=vec![copy(&s[0]),copy(&s[0])]; assert_eq!(validate(&a,None),Err(E::DuplicateIndex)); assert_eq!(reconstruct(&a).unwrap_err(),E::DuplicateIndex);}
#[test] fn bad_index() { assert_eq!(Share::from_parts(0,vec![1],2).unwrap_err(),E::InvalidIndex); }
#[test] fn wrong_lengths() {let a=vec![Share::from_parts(1,vec![2],2).unwrap(), Share::from_parts(2,vec![2,3],2).unwrap()]; assert_eq!(reconstruct(&a).unwrap_err(),E::InconsistentShareLength); assert_eq!(validate(&a[..1],Some(2)),Err(E::InconsistentShareLength)); }
#[test] fn parameters() {let mut r=rand::rng(); assert_eq!(split(b"x",5,3,&mut r).unwrap_err(),E::InvalidParameters); assert_eq!(split(b"x",1,5,&mut r).unwrap_err(),E::InvalidParameters); assert_eq!(split(b"x",2,1,&mut r).unwrap_err(),E::InvalidParameters); assert_eq!(split(b"",2,5,&mut r).unwrap_err(),E::InvalidSecretLength); assert_eq!(split(&[0;1025],2,5,&mut r).unwrap_err(),E::InvalidSecretLength); assert_eq!(Share::from_parts(1,vec![1],1).unwrap_err(),E::InvalidParameters); assert_eq!(Share::from_parts(1,vec![],2).unwrap_err(),E::InvalidSecretLength); }
#[test] fn combinations() { let s=make(); let mut count=0; for i in 0..5 {for j in i+1..5 {for k in j+1..5 {let shares=[copy(&s[i]),copy(&s[j]),copy(&s[k])]; assert_eq!(&**reconstruct(&shares).unwrap(),b"test secret"); count+=1;}}} assert_eq!(count,10); }
#[test] fn debug_redacted() {let s=Share::from_parts(7,b"supersecret".to_vec(),2).unwrap(); let x=format!("{s:?}"); assert!(x.contains("[REDACTED; 11 bytes]")); assert!(!x.contains("supersecret")); assert!(!x.contains("115"));}
#[test] fn max_threshold() {let s=split(b"x",255,255,&mut rand::rng()).unwrap(); assert_eq!(s.len(),255); assert_eq!(&**reconstruct(&s).unwrap(),b"x");}
#[test] fn max_length() {let input=vec![42;1024]; let s=split(&input,2,3,&mut rand::rng()).unwrap(); assert_eq!(&**reconstruct(&s[..2]).unwrap(),input);}
#[test] fn threshold_errors() {let s=make(); assert_eq!(reconstruct(&s[..4]).unwrap_err(),E::TooManyShares); let other=Share::from_parts(6,vec![0;11],2).unwrap(); let a=[copy(&s[0]),other]; assert_eq!(validate(&a,None),Err(E::InconsistentThreshold)); assert_eq!(validate(&s,Some(11)),Ok(()));}
