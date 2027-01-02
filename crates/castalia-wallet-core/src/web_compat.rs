//! First-party Web adapter over the same custody core as native and extension.
//! Retains the published Web v1 formats; it does not install trust or membership.
use crate::{
    CustodyError, OpenedWallet, Result, closed, create_wallet, decode_exact, derive_key,
    import_wallet, portable::parse_unique,
};
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

const MAX: usize = 1_048_576;
const MAGIC: &[u8] = b"castalia.files-folder-backup.v1\0";
const FRAME: usize = 1_048_576;
const MAX_ZIP: usize = 128 * FRAME;
const HEADER: usize = MAGIC.len() + 4 + 12 + 12 + 56;
const LOCAL_DOMAIN: &str = "castalia/castaway-local-section/v1";
const BACKUP_DOMAIN: &str = "castalia/files-folder-backup/wrapping/v1";
pub(crate) const CASTAWAY_WALLET_SCHEMA: &str = "castalia.castaway-wallet.v1";
const CASTAWAY_WALLET_SUITE: &str = "HKDF-SHA-256+A256GCM";
const CASTAWAY_WALLET_WRAP_V1: &[u8] = b"castalia/castaway-wallet/wrapping/v1";
const CASTAWAY_WALLET_KEY_VERSION: u64 = 1;

fn invalid() -> CustodyError {
    CustodyError::InvalidWalletFile
}
fn exact(value: &Value, fields: &[&str]) -> Result<()> {
    let object = value.as_object().ok_or_else(invalid)?;
    if object.len() != fields.len() || fields.iter().any(|k| !object.contains_key(*k)) {
        return Err(invalid());
    }
    Ok(())
}
fn object(raw: &str) -> Result<Value> {
    if raw.is_empty() || raw.len() > MAX {
        return Err(invalid());
    }
    let value = parse_unique(raw).map_err(closed)?;
    if !value.is_object() {
        return Err(invalid());
    }
    Ok(value)
}
fn canonical(value: &Value) -> Result<Vec<u8>> {
    serde_jcs::to_vec(value).map_err(closed)
}
fn aead(nonce: &[u8; 12]) -> Value {
    json!({"name":"AES-256-GCM","nonce":B64.encode(nonce),"tagBits":128})
}
fn nonce(value: &Value) -> Result<[u8; 12]> {
    exact(value, &["name", "nonce", "tagBits"])?;
    if value["name"] != "AES-256-GCM" || value["tagBits"] != 128 {
        return Err(invalid());
    }
    decode_exact(value["nonce"].as_str().ok_or_else(invalid)?)
}
fn encrypt(key: &[u8], nonce: &[u8; 12], aad: &[u8], bytes: &[u8]) -> Result<Vec<u8>> {
    Aes256Gcm::new_from_slice(key)
        .map_err(closed)?
        .encrypt(nonce.into(), Payload { msg: bytes, aad })
        .map_err(closed)
}
fn decrypt(key: &[u8], nonce: &[u8; 12], aad: &[u8], bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Aes256Gcm::new_from_slice(key)
        .map_err(closed)?
        .decrypt(nonce.into(), Payload { msg: bytes, aad })
        .map(Zeroizing::new)
        .map_err(closed)
}
fn seal(
    mut header: Value,
    value: &Value,
    key: &[u8],
    nonce: &[u8; 12],
) -> Result<Zeroizing<String>> {
    let plaintext = Zeroizing::new(canonical(value)?);
    let bytes = encrypt(key, nonce, &canonical(&header)?, &plaintext)?;
    header["ciphertext"] = json!(B64.encode(bytes));
    let encoded = serde_jcs::to_string(&header).map_err(closed)?;
    if encoded.len() > MAX {
        return Err(invalid());
    }
    Ok(Zeroizing::new(encoded))
}
fn open(mut envelope: Value, key: &[u8]) -> Result<Zeroizing<String>> {
    let nonce = nonce(&envelope["aead"])?;
    let encoded = envelope
        .as_object_mut()
        .ok_or_else(invalid)?
        .remove("ciphertext")
        .ok_or_else(invalid)?;
    let encoded = encoded.as_str().ok_or_else(invalid)?;
    let bytes = B64.decode(encoded).map_err(closed)?;
    if B64.encode(&bytes) != encoded || bytes.len() < 16 {
        return Err(invalid());
    }
    let plaintext = decrypt(key, &nonce, &canonical(&envelope)?, &bytes)?;
    let text = Zeroizing::new(String::from_utf8(plaintext.to_vec()).map_err(closed)?);
    object(&text)?;
    Ok(text)
}
fn data_contents(value: &Value, wallet: &OpenedWallet) -> Result<()> {
    let owner = wallet.public_key_hex();
    exact(value, &["schema", "version", "sections"])?;
    let version = crate::portable::contents_version(value).map_err(closed)?;
    if version >= 2 {
        crate::portable::validate_descriptors(wallet, value).map_err(closed)?;
        if version == 2 || value["sections"].get("walletIdentities").is_some() {
            crate::wallet_identities::validate(&value["sections"]["walletIdentities"], &owner)
                .map_err(closed)?;
        }
        if value["sections"]["identity"]["subject"]["memberKey"] != owner {
            return Err(invalid());
        }
    }
    let sections = value["sections"].as_object().ok_or_else(invalid)?;
    if !sections.get("identity").is_some_and(Value::is_object)
        || sections.keys().any(|k| {
            !([
                "identity",
                "memberships",
                "scopedMemberships",
                "chainAccounts",
            ]
            .contains(&k.as_str())
                || (version >= 2 && k == "walletIdentities")
                || (version == 3 && k == "feeds"))
        })
        || ["memberships", "scopedMemberships"]
            .iter()
            .any(|k| sections.get(*k).is_some_and(|v| !v.is_array()))
    {
        return Err(invalid());
    }
    if let Some(value) = sections.get("chainAccounts") {
        let section: crate::ChainAccountsSection =
            serde_json::from_value(value.clone()).map_err(closed)?;
        if section.schema != "zenith.chain-accounts-section.v1"
            || section.version != 1
            || section.authority != "descriptor-only"
            || section.recovery != "castalia.wallet-custody.v1"
        {
            return Err(invalid());
        }
    }
    Ok(())
}

pub fn restore_wallet_from_recovery_key(
    key: &str,
    password: &str,
    created_at: u64,
) -> Result<(OpenedWallet, Zeroizing<String>)> {
    let parts: Vec<_> = key.split('.').collect();
    if parts.len() != 3 || parts[0] != "castalia-recovery-key-v1" {
        return Err(invalid());
    }
    let seed = Zeroizing::new(decode_exact::<32>(parts[1])?);
    let checksum = decode_exact::<4>(parts[2])?;
    let mut h = blake3::Hasher::new();
    h.update(b"castalia/recovery-key/v1\0");
    h.update(seed.as_ref());
    if !bool::from(checksum.ct_eq(&h.finalize().as_bytes()[..4])) {
        return Err(invalid());
    }
    let wallet = OpenedWallet::from_signing_key(SigningKey::from_bytes(&seed), created_at);
    let file = wallet.export_randomized(password)?;
    Ok((wallet, file))
}

impl OpenedWallet {
    fn web_key(&self, domain: &str) -> Zeroizing<[u8; 32]> {
        let seed = Zeroizing::new(self.signing_key.to_bytes());
        Zeroizing::new(blake3::derive_key(domain, seed.as_ref()))
    }
    pub fn recovery_key(&self) -> Zeroizing<String> {
        let seed = Zeroizing::new(self.signing_key.to_bytes());
        let mut h = blake3::Hasher::new();
        h.update(b"castalia/recovery-key/v1\0");
        h.update(seed.as_ref());
        Zeroizing::new(format!(
            "castalia-recovery-key-v1.{}.{}",
            B64.encode(seed.as_ref()),
            B64.encode(&h.finalize().as_bytes()[..4])
        ))
    }
    pub fn sign_zenith_membership_join(&self) -> [u8; 64] {
        let mut bytes = b"castalia/zenith-membership-join/v3\0".to_vec();
        bytes.extend(self.signing_key.verifying_key().to_bytes());
        self.signing_key.sign(&bytes).to_bytes()
    }
    pub fn sign_scoped_membership_join(&self, scope: &str) -> Result<[u8; 64]> {
        let scope = crate::decode_hex_32(scope)?;
        let mut bytes = b"castalia/scoped-membership-join/v4\0".to_vec();
        bytes.extend(self.signing_key.verifying_key().to_bytes());
        bytes.extend(scope);
        Ok(self.signing_key.sign(&bytes).to_bytes())
    }
    pub fn seal_identity_section(&self, raw: &str) -> Result<Zeroizing<String>> {
        let value = object(raw)?;
        let mut n = [0; 12];
        OsRng.fill_bytes(&mut n);
        seal(
            json!({"schema":"castalia.castaway-local-section.v1","ownerPublicKey":self.public_key_hex(),"keyDerivation":"BLAKE3-DERIVE-KEY","aead":aead(&n)}),
            &value,
            self.web_key(LOCAL_DOMAIN).as_ref(),
            &n,
        )
    }
    pub fn open_identity_section(&self, raw: &[u8]) -> Result<Zeroizing<String>> {
        let value = object(std::str::from_utf8(raw).map_err(closed)?)?;
        exact(
            &value,
            &[
                "schema",
                "ownerPublicKey",
                "keyDerivation",
                "aead",
                "ciphertext",
            ],
        )?;
        if value["schema"] != "castalia.castaway-local-section.v1"
            || value["ownerPublicKey"] != self.public_key_hex()
            || value["keyDerivation"] != "BLAKE3-DERIVE-KEY"
        {
            return Err(invalid());
        }
        open(value, self.web_key(LOCAL_DOMAIN).as_ref())
    }
    pub fn export_castaway(
        &self,
        raw: &str,
        password: &str,
        time: u64,
    ) -> Result<Zeroizing<String>> {
        let value = object(raw)?;
        data_contents(&value, self)?;
        if crate::portable::contents_version(&value).map_err(closed)? == 3 {
            return Err(CustodyError::FeedWriterNotQualified);
        }
        let mut salt = [0; 16];
        let mut n = [0; 12];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut n);
        let v2 = crate::portable::contents_version(&value).map_err(closed)? == 2;
        seal(
            json!({"schema":if v2 {"castalia.castaway.v2"} else {"castalia.castaway.v1"},"contentsSchema":if v2 {"castalia.castaway-contents.v2"} else {"castalia.castaway-contents.v1"},"ownerPublicKey":self.public_key_hex(),"exportedAt":time,"kdf":{"name":"Argon2id","version":19,"salt":B64.encode(salt),"memoryKiB":65536,"iterations":3,"parallelism":1,"derivedKeyBytes":32},"aead":aead(&n)}),
            &value,
            derive_key(password, &salt)?.as_ref(),
            &n,
        )
    }
    pub fn import_castaway(&self, raw: &[u8], password: &str) -> Result<Zeroizing<String>> {
        let value = object(std::str::from_utf8(raw).map_err(closed)?)?;
        if value["schema"] == CASTAWAY_WALLET_SCHEMA {
            return self.import_wallet_castaway(raw);
        }
        exact(
            &value,
            &[
                "schema",
                "contentsSchema",
                "ownerPublicKey",
                "exportedAt",
                "kdf",
                "aead",
                "ciphertext",
            ],
        )?;
        let file_version = crate::portable::envelope_version(&value).map_err(closed)?;
        if value["ownerPublicKey"] != self.public_key_hex()
            || value["exportedAt"].as_u64().is_none()
        {
            return Err(invalid());
        }
        let kdf: crate::KdfHeader = serde_json::from_value(value["kdf"].clone()).map_err(closed)?;
        if kdf.name != "Argon2id"
            || kdf.version != 19
            || kdf.memory_kib != 65536
            || kdf.iterations != 3
            || kdf.parallelism != 1
            || kdf.derived_key_bytes != 32
        {
            return Err(invalid());
        }
        let key = derive_key(password, &decode_exact::<16>(&kdf.salt)?)?;
        let plaintext = open(value, key.as_ref())?;
        let contents = object(&plaintext)?;
        data_contents(&contents, self)?;
        if crate::portable::contents_version(&contents).map_err(closed)? != file_version {
            return Err(invalid());
        }
        Ok(plaintext)
    }
    fn castaway_wrapping_key(&self, salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let seed = Zeroizing::new(self.signing_key.to_bytes());
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(salt), seed.as_ref())
            .expand(CASTAWAY_WALLET_WRAP_V1, key.as_mut())
            .map_err(|_| invalid())?;
        Ok(key)
    }

    fn validate_wallet_castaway_contents(&self, value: &Value) -> Result<()> {
        if crate::portable::contents_version(value).map_err(closed)? > 2 {
            return Err(invalid());
        }
        crate::portable::validate_descriptors(self, value).map_err(closed)
    }

    pub fn export_wallet_castaway(&self, raw: &str) -> Result<Zeroizing<String>> {
        let contents = object(raw)?;
        self.validate_wallet_castaway_contents(&contents)?;
        let mut salt = [0; 32];
        let mut wrap_nonce = [0; 12];
        let mut data_nonce = [0; 12];
        let mut data_key = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut wrap_nonce);
        OsRng.fill_bytes(&mut data_nonce);
        OsRng.fill_bytes(data_key.as_mut());
        let mut header = json!({
            "schema": CASTAWAY_WALLET_SCHEMA,
            "suite": CASTAWAY_WALLET_SUITE,
            "keyVersion": CASTAWAY_WALLET_KEY_VERSION,
            "salt": B64.encode(salt),
            "wrapNonce": B64.encode(wrap_nonce),
            "aead": aead(&data_nonce),
        });
        let wrapped = encrypt(
            self.castaway_wrapping_key(&salt)?.as_ref(),
            &wrap_nonce,
            &canonical(&header)?,
            data_key.as_ref(),
        )?;
        header["wrappedKey"] = json!(B64.encode(wrapped));
        seal(header, &contents, data_key.as_ref(), &data_nonce)
    }

    pub fn import_wallet_castaway(&self, raw: &[u8]) -> Result<Zeroizing<String>> {
        let envelope = object(std::str::from_utf8(raw).map_err(closed)?)?;
        exact(
            &envelope,
            &[
                "schema",
                "suite",
                "keyVersion",
                "salt",
                "wrapNonce",
                "aead",
                "wrappedKey",
                "ciphertext",
            ],
        )?;
        if envelope["schema"] != CASTAWAY_WALLET_SCHEMA
            || envelope["suite"] != CASTAWAY_WALLET_SUITE
            || envelope["keyVersion"] != CASTAWAY_WALLET_KEY_VERSION
        {
            return Err(invalid());
        }
        let salt = decode_exact::<32>(envelope["salt"].as_str().ok_or_else(invalid)?)?;
        let wrap_nonce = decode_exact::<12>(envelope["wrapNonce"].as_str().ok_or_else(invalid)?)?;
        let wrapped = decode_exact::<48>(envelope["wrappedKey"].as_str().ok_or_else(invalid)?)?;
        nonce(&envelope["aead"])?;
        let mut wrap_header = envelope.clone();
        let fields = wrap_header.as_object_mut().ok_or_else(invalid)?;
        fields.remove("wrappedKey");
        fields.remove("ciphertext");
        let data_key = decrypt(
            self.castaway_wrapping_key(&salt)?.as_ref(),
            &wrap_nonce,
            &canonical(&wrap_header)?,
            &wrapped,
        )?;
        let plaintext = open(envelope, &data_key)?;
        self.validate_wallet_castaway_contents(&object(&plaintext)?)?;
        Ok(plaintext)
    }

    pub fn validate_castaway_descriptors(&self, raw: &str) -> Result<String> {
        let value = object(raw)?;
        crate::portable::validate_descriptors(self, &value).map_err(closed)?;
        serde_json::to_string(&value).map_err(closed)
    }
    /// Validate the descriptor/owner shape and reserve the complete portable file
    /// size without deriving a password key or enabling an export writer.
    /// This does not verify membership trust or grant disclosure authority.
    pub fn preflight_castaway_descriptors(&self, raw: &str) -> Result<usize> {
        let value = object(raw)?;
        crate::portable::validate_descriptors(self, &value).map_err(closed)?;
        crate::portable::preflight_export_size(&value).map_err(closed)
    }
    pub fn validate_wallet_identities(&self, raw: &str) -> Result<String> {
        let value = crate::wallet_identities::validate(&object(raw)?, &self.public_key_hex())
            .map_err(closed)?;
        serde_json::to_string(&value).map_err(closed)
    }
    pub fn merge_wallet_identities(&self, current: &str, incoming: &str) -> Result<String> {
        let value = crate::wallet_identities::merge(
            &object(current)?,
            &object(incoming)?,
            &self.public_key_hex(),
        )
        .map_err(closed)?;
        serde_json::to_string(&value).map_err(closed)
    }
    pub fn seal_files_backup(&self, zip: &[u8]) -> Result<Vec<u8>> {
        if zip.is_empty() || zip.len() > MAX_ZIP {
            return Err(invalid());
        }
        let mut key = Zeroizing::new([0; 32]);
        let mut wrap = [0; 12];
        let mut frame = [0; 12];
        OsRng.fill_bytes(key.as_mut());
        OsRng.fill_bytes(&mut wrap);
        OsRng.fill_bytes(&mut frame);
        let mut header = MAGIC.to_vec();
        header.extend((FRAME as u32).to_be_bytes());
        header.extend(wrap);
        header.extend(frame);
        let mut wrapped = Zeroizing::new(key.to_vec());
        wrapped.extend((zip.len() as u64).to_be_bytes());
        header.extend(encrypt(
            self.web_key(BACKUP_DOMAIN).as_ref(),
            &wrap,
            &header,
            &wrapped,
        )?);
        let mut result = header.clone();
        for (index, chunk) in zip.chunks(FRAME).enumerate() {
            let mut nonce = frame;
            nonce[8..].copy_from_slice(&(index as u32).to_be_bytes());
            let mut aad = header.clone();
            aad.extend((index as u32).to_be_bytes());
            aad.extend((chunk.len() as u32).to_be_bytes());
            aad.push(u8::from(index == (zip.len() - 1) / FRAME));
            result.extend((chunk.len() as u32).to_be_bytes());
            result.extend(encrypt(key.as_ref(), &nonce, &aad, chunk)?);
        }
        Ok(result)
    }
    pub fn open_files_backup(&self, file: &[u8]) -> Result<Vec<u8>> {
        if file.len() < HEADER
            || file.len() > HEADER + MAX_ZIP + (MAX_ZIP / FRAME + 1) * 20
            || !file.starts_with(MAGIC)
        {
            return Err(invalid());
        }
        let offset = MAGIC.len();
        if file[offset..offset + 4] != (FRAME as u32).to_be_bytes() {
            return Err(invalid());
        }
        let wrap: [u8; 12] = file[offset + 4..offset + 16].try_into().map_err(closed)?;
        let frame: [u8; 12] = file[offset + 16..offset + 28].try_into().map_err(closed)?;
        let unwrapped = decrypt(
            self.web_key(BACKUP_DOMAIN).as_ref(),
            &wrap,
            &file[..HEADER - 56],
            &file[HEADER - 56..HEADER],
        )?;
        if unwrapped.len() != 40 {
            return Err(invalid());
        }
        let total = u64::from_be_bytes(unwrapped[32..40].try_into().map_err(closed)?);
        if total == 0 || total > MAX_ZIP as u64 {
            return Err(invalid());
        }
        let total = total as usize;
        let count = total.div_ceil(FRAME);
        let mut result = Vec::with_capacity(total);
        let mut cursor = HEADER;
        for index in 0..count {
            let length = u32::from_be_bytes(
                file.get(cursor..cursor + 4)
                    .ok_or_else(invalid)?
                    .try_into()
                    .map_err(closed)?,
            ) as usize;
            cursor += 4;
            if length != (total - result.len()).min(FRAME) {
                return Err(invalid());
            }
            let bytes = file.get(cursor..cursor + length + 16).ok_or_else(invalid)?;
            let mut nonce = frame;
            nonce[8..].copy_from_slice(&(index as u32).to_be_bytes());
            let mut aad = file[..HEADER].to_vec();
            aad.extend((index as u32).to_be_bytes());
            aad.extend((length as u32).to_be_bytes());
            aad.push(u8::from(index + 1 == count));
            let plain = decrypt(&unwrapped[..32], &nonce, &aad, bytes)?;
            result.extend_from_slice(&plain);
            cursor += length + 16;
        }
        if cursor != file.len() || result.len() != total {
            return Err(invalid());
        }
        Ok(result)
    }
}

#[cfg(all(feature = "web-direct-join-draft", any(target_arch = "wasm32", test)))]
pub(crate) mod direct_join;

#[cfg(all(
    any(feature = "g3-web", feature = "g3-chrome"),
    any(target_arch = "wasm32", test)
))]
pub(crate) mod g3;

// Public Directory publication (profile v4) beside the G3 Web session, never in direct_join.
#[cfg(all(
    feature = "web-directory-public",
    feature = "g3-web",
    any(target_arch = "wasm32", test)
))]
mod public_directory;

#[cfg(all(feature = "web-directory-durable", feature = "web-directory-trial"))]
compile_error!("web-directory-durable and web-directory-trial are mutually exclusive");
#[cfg(all(
    feature = "web-directory-public",
    any(feature = "web-directory-durable", feature = "web-directory-trial")
))]
compile_error!("the public Directory profile excludes the Halifax trial and durable profiles");

#[cfg(feature = "reviewed-custody")]
mod reviewed;

#[wasm_bindgen]
#[derive(Default)]
pub struct WebWalletCustody {
    #[cfg(feature = "reviewed-custody")]
    reviewed: crate::reviewed_custody::ReviewedCustody,
    #[cfg(all(feature = "g3-web", target_arch = "wasm32"))]
    g3: g3::Session,
    #[cfg(all(
        feature = "g3-web",
        feature = "web-directory-public",
        target_arch = "wasm32"
    ))]
    public: public_directory::Session,
    #[cfg(all(feature = "web-direct-join-draft", target_arch = "wasm32"))]
    join: Option<direct_join::Pending>,
    #[cfg(all(
        any(feature = "web-directory-trial", feature = "web-directory-durable"),
        target_arch = "wasm32"
    ))]
    disclosure: Option<direct_join::Disclosure>,
    inner: Option<OpenedWallet>,
}
fn js_closed(error: CustodyError) -> JsValue {
    JsValue::from_str(&error.to_string())
}
impl WebWalletCustody {
    fn wallet(&self) -> core::result::Result<&OpenedWallet, JsValue> {
        self.inner.as_ref().ok_or_else(|| js_closed(invalid()))
    }
}
#[wasm_bindgen]
impl WebWalletCustody {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }
    pub fn create(&mut self, password: &str, time: u64) -> core::result::Result<String, JsValue> {
        #[cfg(all(feature = "web-direct-join-draft", target_arch = "wasm32"))]
        self.cancel_direct_join();
        #[cfg(all(feature = "g3-web", target_arch = "wasm32"))]
        self.cancel_g3();
        #[cfg(all(
            feature = "g3-web",
            feature = "web-directory-public",
            target_arch = "wasm32"
        ))]
        self.public.clear();
        #[cfg(feature = "reviewed-custody")]
        self.reviewed.cancel();
        let (w, file) = create_wallet(password, time).map_err(js_closed)?;
        self.inner = Some(w);
        Ok(file.to_string())
    }
    #[wasm_bindgen(js_name=restoreFromRecoveryKey)]
    pub fn restore(
        &mut self,
        key: &str,
        password: &str,
        time: u64,
    ) -> core::result::Result<String, JsValue> {
        #[cfg(all(feature = "web-direct-join-draft", target_arch = "wasm32"))]
        self.cancel_direct_join();
        #[cfg(all(feature = "g3-web", target_arch = "wasm32"))]
        self.cancel_g3();
        #[cfg(all(
            feature = "g3-web",
            feature = "web-directory-public",
            target_arch = "wasm32"
        ))]
        self.public.clear();
        #[cfg(feature = "reviewed-custody")]
        self.reviewed.cancel();
        let (w, file) = restore_wallet_from_recovery_key(key, password, time).map_err(js_closed)?;
        self.inner = Some(w);
        Ok(file.to_string())
    }
    pub fn unlock(&mut self, file: &[u8], password: &str) -> core::result::Result<String, JsValue> {
        #[cfg(all(feature = "web-direct-join-draft", target_arch = "wasm32"))]
        self.cancel_direct_join();
        #[cfg(all(feature = "g3-web", target_arch = "wasm32"))]
        self.cancel_g3();
        #[cfg(all(
            feature = "g3-web",
            feature = "web-directory-public",
            target_arch = "wasm32"
        ))]
        self.public.clear();
        #[cfg(feature = "reviewed-custody")]
        self.reviewed.cancel();
        let w = import_wallet(file, password).map_err(js_closed)?;
        let public = w.public_key_hex();
        self.inner = Some(w);
        Ok(public)
    }
    #[wasm_bindgen(js_name=exportRandomized)]
    pub fn export(&self, password: &str) -> core::result::Result<String, JsValue> {
        self.wallet()?
            .export_randomized(password)
            .map(|v| v.to_string())
            .map_err(js_closed)
    }
    #[wasm_bindgen(js_name=publicKey)]
    pub fn public_key(&self) -> core::result::Result<String, JsValue> {
        Ok(self.wallet()?.public_key_hex())
    }
    #[wasm_bindgen(js_name=mlDsaPublicKey)]
    pub fn ml_dsa_public_key(&self) -> core::result::Result<String, JsValue> {
        Ok(self.wallet()?.ml_dsa_public_key_base64url())
    }
    #[wasm_bindgen(js_name=mlDsaPublicKeyCommitment)]
    pub fn commitment(&self) -> core::result::Result<String, JsValue> {
        Ok(self.wallet()?.ml_dsa_public_key_commitment_hex())
    }
    #[wasm_bindgen(js_name=chainAccounts)]
    pub fn accounts(&self) -> core::result::Result<String, JsValue> {
        self.wallet()?.chain_accounts().map_err(js_closed)
    }
    #[wasm_bindgen(js_name=recoveryKey)]
    pub fn recovery_key(&self) -> core::result::Result<String, JsValue> {
        Ok(self.wallet()?.recovery_key().to_string())
    }
    #[wasm_bindgen(js_name=signZenithMembershipJoin)]
    pub fn join(&self) -> core::result::Result<Vec<u8>, JsValue> {
        Ok(self.wallet()?.sign_zenith_membership_join().to_vec())
    }
    #[wasm_bindgen(js_name=signSelectedClaims)]
    pub fn sign_selected_claims(
        &self,
        encrypted_profile: &str,
        approved_claims: &str,
        created_at: u64,
    ) -> core::result::Result<String, JsValue> {
        self.wallet()?
            .sign_selected_claims(encrypted_profile.as_bytes(), approved_claims, created_at)
            .map_err(js_closed)
    }
    #[wasm_bindgen(js_name=signScopedMembershipJoin)]
    pub fn scoped_join(&self, scope: &str) -> core::result::Result<Vec<u8>, JsValue> {
        self.wallet()?
            .sign_scoped_membership_join(scope)
            .map(|v| v.to_vec())
            .map_err(js_closed)
    }
    #[cfg(not(any(feature = "g3-web", feature = "g3-chrome")))]
    #[wasm_bindgen(js_name=signDreggPq)]
    pub fn sign_dregg_pq(&self, bytes: &[u8]) -> core::result::Result<Vec<u8>, JsValue> {
        self.wallet()?.sign_dregg_pq(bytes).map_err(js_closed)
    }
    #[wasm_bindgen(js_name=sealIdentitySection)]
    pub fn seal_identity(&self, value: &str) -> core::result::Result<String, JsValue> {
        self.wallet()?
            .seal_identity_section(value)
            .map(|v| v.to_string())
            .map_err(js_closed)
    }
    #[wasm_bindgen(js_name=openIdentitySection)]
    pub fn open_identity(&self, value: &[u8]) -> core::result::Result<String, JsValue> {
        self.wallet()?
            .open_identity_section(value)
            .map(|v| v.to_string())
            .map_err(js_closed)
    }
    #[wasm_bindgen(js_name=exportCastaway)]
    pub fn export_data(
        &self,
        value: &str,
        password: &str,
        time: u64,
    ) -> core::result::Result<String, JsValue> {
        self.wallet()?
            .export_castaway(value, password, time)
            .map(|v| v.to_string())
            .map_err(js_closed)
    }
    #[wasm_bindgen(js_name=importCastaway)]
    pub fn import_data(
        &self,
        value: &[u8],
        password: &str,
    ) -> core::result::Result<String, JsValue> {
        self.wallet()?
            .import_castaway(value, password)
            .map(|v| v.to_string())
            .map_err(js_closed)
    }
    #[wasm_bindgen(js_name=exportWalletCastaway)]
    pub fn export_wallet_data(&self, value: &str) -> core::result::Result<String, JsValue> {
        self.wallet()?
            .export_wallet_castaway(value)
            .map(|v| v.to_string())
            .map_err(js_closed)
    }
    #[wasm_bindgen(js_name=importWalletCastaway)]
    pub fn import_wallet_data(&self, value: &[u8]) -> core::result::Result<String, JsValue> {
        self.wallet()?
            .import_wallet_castaway(value)
            .map(|v| v.to_string())
            .map_err(js_closed)
    }
    #[wasm_bindgen(js_name=preflightCastawayDescriptors)]
    pub fn preflight_castaway_descriptors(
        &self,
        value: &str,
    ) -> core::result::Result<usize, JsValue> {
        self.wallet()?
            .preflight_castaway_descriptors(value)
            .map_err(js_closed)
    }
    #[wasm_bindgen(js_name=validateWalletIdentities)]
    pub fn validate_identities(&self, value: &str) -> core::result::Result<String, JsValue> {
        self.wallet()?
            .validate_wallet_identities(value)
            .map_err(js_closed)
    }
    #[wasm_bindgen(js_name=mergeWalletIdentities)]
    pub fn merge_identities(
        &self,
        current: &str,
        incoming: &str,
    ) -> core::result::Result<String, JsValue> {
        self.wallet()?
            .merge_wallet_identities(current, incoming)
            .map_err(js_closed)
    }
    #[wasm_bindgen(js_name=sealFilesBackup)]
    pub fn seal_files(&self, value: &[u8]) -> core::result::Result<Vec<u8>, JsValue> {
        self.wallet()?.seal_files_backup(value).map_err(js_closed)
    }
    #[wasm_bindgen(js_name=openFilesBackup)]
    pub fn open_files(&self, value: &[u8]) -> core::result::Result<Vec<u8>, JsValue> {
        self.wallet()?.open_files_backup(value).map_err(js_closed)
    }
    pub fn lock(&mut self) {
        #[cfg(all(feature = "web-direct-join-draft", target_arch = "wasm32"))]
        self.cancel_direct_join();
        #[cfg(all(feature = "g3-web", target_arch = "wasm32"))]
        self.cancel_g3();
        #[cfg(all(
            feature = "g3-web",
            feature = "web-directory-public",
            target_arch = "wasm32"
        ))]
        self.public.clear();
        #[cfg(feature = "reviewed-custody")]
        self.reviewed.cancel();
        self.inner = None;
    }
}

#[cfg(test)]
mod wallet_castaway_tests {
    use super::*;

    #[test]
    fn wallet_castaway_restores_without_export_password_and_preserves_identity() {
        let (wallet, recovery) = create_wallet("test wallet recovery password", 1).unwrap();
        let contents = crate::portable::empty_contents(&wallet, 1).unwrap();
        let first = wallet
            .export_wallet_castaway(&contents.to_string())
            .unwrap();
        let second = wallet
            .export_wallet_castaway(&contents.to_string())
            .unwrap();
        let first_envelope = object(&first).unwrap();
        let second_envelope = object(&second).unwrap();
        for field in ["salt", "wrapNonce", "wrappedKey", "aead", "ciphertext"] {
            assert_ne!(first_envelope[field], second_envelope[field]);
        }
        assert!(!first.contains(&wallet.public_key_hex()));
        let restored = import_wallet(recovery.as_bytes(), "test wallet recovery password").unwrap();
        assert_eq!(wallet.public_key_hex(), restored.public_key_hex());
        assert_eq!(
            wallet.ml_dsa_public_key_base64url(),
            restored.ml_dsa_public_key_base64url()
        );
        assert_eq!(
            wallet.ml_dsa_public_key_commitment_hex(),
            restored.ml_dsa_public_key_commitment_hex()
        );
        assert_eq!(
            crate::portable::import(&restored, &first, "", &Default::default()).unwrap(),
            contents
        );
        assert_eq!(
            object(&restored.import_wallet_castaway(second.as_bytes()).unwrap()).unwrap(),
            contents
        );

        let legacy = wallet
            .export_castaway(&contents.to_string(), "disposable vault passphrase", 1)
            .unwrap();
        assert_eq!(
            object(
                &restored
                    .import_castaway(legacy.as_bytes(), "disposable vault passphrase")
                    .unwrap()
            )
            .unwrap(),
            contents
        );
        assert!(restored.import_castaway(legacy.as_bytes(), "").is_err());
        let (other, _) = create_wallet("different test wallet password", 1).unwrap();
        assert!(other.import_wallet_castaway(first.as_bytes()).is_err());
        assert!(other.export_wallet_castaway(&contents.to_string()).is_err());
        let mut invalid = contents.clone();
        invalid["sections"]["identity"]["recoveryRoot"] = json!("disallowed");
        assert!(wallet.export_wallet_castaway(&invalid.to_string()).is_err());

        for field in ["salt", "wrapNonce", "wrappedKey", "ciphertext"] {
            let mut bad = first_envelope.clone();
            let mut value = B64.decode(bad[field].as_str().unwrap()).unwrap();
            value[0] ^= 1;
            bad[field] = json!(B64.encode(value));
            assert!(
                restored
                    .import_wallet_castaway(bad.to_string().as_bytes())
                    .is_err(),
                "{field}"
            );
        }
        for (field, value) in [
            ("keyVersion", json!(2)),
            ("schema", json!("castalia.castaway-wallet.v2")),
            ("suite", json!("other")),
            ("ownerPublicKey", json!(wallet.public_key_hex())),
        ] {
            let mut bad = first_envelope.clone();
            bad[field] = value;
            assert!(
                restored
                    .import_wallet_castaway(bad.to_string().as_bytes())
                    .is_err(),
                "{field}"
            );
        }
    }
}

#[cfg(all(
    any(
        feature = "web-directory-trial",
        feature = "web-directory-durable",
        feature = "web-directory-public"
    ),
    any(target_arch = "wasm32", test)
))]
mod publication;

// Without the public profile a givenName object is neither a body nor a header,
// so the Halifax trial and durable Disclosure refuse it before signing.
#[cfg(all(
    test,
    any(feature = "web-directory-trial", feature = "web-directory-durable")
))]
#[test]
fn given_name_is_refused_outside_the_public_profile() {
    use publication::{AUDIENCE, Body, DOMAIN, Fields, Header, object_id};
    assert!(!publication::PUBLIC);
    let fields: Fields = serde_json::from_value(json!({"givenName": "Synthetic Given"})).unwrap();
    assert_eq!(fields.kind(), None);
    let body = Body {
        salt: "11".repeat(32),
        fields,
    };
    assert!(!body.valid());
    let id = "33".repeat(32);
    let header = |kind: &str| Header {
        schema: String::from_utf8(DOMAIN.to_vec()).unwrap(),
        kind: kind.into(),
        object: object_id(&id, &id, kind),
        item: None,
        genesis: id.clone(),
        federation: id.clone(),
        member: id.clone(),
        cell: id.clone(),
        pair: id.clone(),
        receipt: id.clone(),
        epoch: 0,
        audience: AUDIENCE.into(),
        operation: "publish".into(),
        revision: 1,
        predecessor: None,
        body: Some(body.digest()),
        created: 1,
        payer: id.clone(),
        nonce: 1,
        previous: id.clone(),
        fee: 3606,
    };
    assert!(header("displayName").valid());
    assert!(!header("givenName").valid());
}
