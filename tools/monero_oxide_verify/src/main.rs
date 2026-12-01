use curve25519_dalek::{
    traits::{Identity, IsIdentity},
    EdwardsPoint, Scalar,
};
use monero_oxide::{
    ed25519::CompressedPoint,
    ringct::{RctPrunable, RctType},
    transaction::{Input, NotPruned, Timelock, Transaction},
};
use serde::Deserialize;
use serde_json::json;

const RING_SIZE: usize = 16;

#[derive(Deserialize)]
struct InputData {
    raw: String,
    rings: Vec<Vec<[String; 2]>>,
}

fn point(text: &str) -> Result<CompressedPoint, String> {
    let bytes: [u8; 32] = hex::decode(text)
        .map_err(|_| "point hex".to_string())?
        .try_into()
        .map_err(|_| "point length".to_string())?;
    Ok(CompressedPoint::from(bytes))
}

fn key_images(tx: &Transaction<NotPruned>) -> Result<Vec<CompressedPoint>, String> {
    match tx {
        Transaction::V2 { prefix, .. } => prefix
            .inputs
            .iter()
            .map(|input| match input {
                Input::ToKey { key_image, .. } => Ok(*key_image),
                Input::Gen(_) => Err("miner input".to_string()),
            })
            .collect(),
        _ => Err("transaction version".to_string()),
    }
}

fn unlock_time(tx: &Transaction<NotPruned>) -> u64 {
    match tx {
        Transaction::V2 { prefix, .. } => match prefix.additional_timelock {
            Timelock::None => 0,
            Timelock::Block(value) => value as u64,
            Timelock::Time(value) => value,
        },
        _ => 0,
    }
}

fn run() -> Result<serde_json::Value, String> {
    let mut input = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)
        .map_err(|_| "stdin".to_string())?;
    let data: InputData = serde_json::from_str(&input).map_err(|e| format!("json: {e}"))?;
    let raw = hex::decode(&data.raw).map_err(|e| format!("raw hex: {e}"))?;
    let mut raw_slice = raw.as_slice();
    let tx = Transaction::<NotPruned>::read(&mut raw_slice)
        .map_err(|e| format!("transaction parse: {e}"))?;
    if !raw_slice.is_empty() {
        return Err("transaction trailing bytes".to_string());
    }
    let hash = tx.signature_hash().ok_or("signature hash")?;
    let images = key_images(&tx)?;
    let images_hex: Vec<String> = images.iter().map(|image| hex::encode(image.to_bytes())).collect();
    let (fee, unlock, clsag, range, balance, outputs) = match &tx {
        Transaction::V2 { prefix, proofs: Some(proofs) } => match &proofs.prunable {
            RctPrunable::Clsag {
                clsags,
                pseudo_outs,
                bulletproof,
            } => {
                if proofs.rct_type() != RctType::ClsagBulletproof
                    && proofs.rct_type() != RctType::ClsagBulletproofPlus
                {
                    return Err("rct type".to_string());
                }
                if data.rings.len() != clsags.len()
                    || data.rings.len() != images.len()
                    || pseudo_outs.len() != images.len()
                {
                    return Err("ring count".to_string());
                }
                let mut rings = Vec::with_capacity(data.rings.len());
                for ring in &data.rings {
                    if ring.len() != RING_SIZE {
                        return Err(format!(
                            "ring size {} (expected {RING_SIZE})",
                            ring.len()
                        ));
                    }
                    let mut parsed = Vec::with_capacity(ring.len());
                    for [public, commitment] in ring {
                        parsed.push([point(public)?, point(commitment)?]);
                    }
                    rings.push(parsed);
                }
                if clsags.is_empty() || prefix.outputs.is_empty() {
                    return Err("empty transaction".to_string());
                }
                let mut clsag = true;
                for index in 0..clsags.len() {
                    clsag &= clsags[index]
                        .verify(
                            rings[index].clone(),
                            &images[index],
                            &pseudo_outs[index],
                            &hash,
                        )
                        .is_ok();
                }
                let mut rng = rand::thread_rng();
                let range = bulletproof.verify(&mut rng, &proofs.base.commitments);
                let hpoint: EdwardsPoint = CompressedPoint::H
                    .decompress()
                    .ok_or("generator")?
                    .into();
                let mut sum = EdwardsPoint::identity();
                for pseudo in pseudo_outs {
                    sum += pseudo.decompress().ok_or("pseudo")?.into();
                }
                for commitment in &proofs.base.commitments {
                    sum -= commitment.decompress().ok_or("commitment")?.into();
                }
                sum -= Scalar::from(proofs.base.fee) * hpoint;
                let balance = sum.is_identity();
                if prefix.outputs.len() != proofs.base.commitments.len() {
                    return Err("output count".to_string());
                }
                let outputs = prefix
                    .outputs
                    .iter()
                    .zip(&proofs.base.commitments)
                    .map(|(output, commitment)| {
                        json!({
                            "key": hex::encode(output.key.to_bytes()),
                            "commitment": hex::encode(commitment.to_bytes()),
                        })
                    })
                    .collect::<Vec<_>>();
                (proofs.base.fee, unlock_time(&tx), clsag, range, balance, outputs)
            }
            _ => return Err("not clsag".to_string()),
        },
        _ => return Err("not ringct".to_string()),
    };
    Ok(json!({
        "ok": clsag && range && balance,
        "txid": hex::encode(tx.hash()),
        "fee": fee,
        "unlock_time": unlock,
        "key_images": images_hex,
        "outputs": outputs,
        "clsag": clsag,
        "range": range,
        "balance": balance,
    }))
}

fn main() {
    match run() {
        Ok(value) => println!("{}", value),
        Err(error) => {
            eprintln!("{}", error);
            std::process::exit(1);
        }
    }
}
