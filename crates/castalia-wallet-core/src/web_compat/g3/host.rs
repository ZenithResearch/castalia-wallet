use super::*;
#[cfg(feature = "g3-chrome")]
use crate::WasmWallet;
#[cfg(feature = "g3-web")]
use crate::WebWalletCustody;
use wasm_bindgen::prelude::*;

const REFUSED: &str = "g3_refused";
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(catch,js_namespace=performance,js_name=now)]
    fn monotonic() -> std::result::Result<f64, JsValue>;
}

pub(crate) fn clock() -> Result<Clock> {
    let expected = option_env!("CASTALIA_G3_ORIGIN").ok_or(())?;
    #[cfg(feature = "g3-chrome")]
    ensure(
        expected
            .strip_prefix("chrome-extension://")
            .is_some_and(|v| v.len() == 32 && v.bytes().all(|b| (b'a'..=b'p').contains(&b))),
    )?;
    #[cfg(feature = "g3-web")]
    match option_env!("CASTALIA_G3_SITE_REVIEW") {
        // A review module has one compile-time origin and no loopback fallback.
        Some("1") => ensure(expected == "https://castalia.zenith-research.ca")?,
        None => {
            let url = url::Url::parse(expected).map_err(|_| ())?;
            ensure(
                url.scheme() == "http"
                    && url.host_str() == Some("127.0.0.1")
                    && url.origin().ascii_serialization() == expected,
            )?;
        }
        Some(_) => return Err(()),
    }
    let loc = js_sys::Reflect::get(&js_sys::global(), &"location".into()).map_err(|_| ())?;
    let origin = js_sys::Reflect::get(&loc, &"origin".into()).map_err(|_| ())?;
    ensure(origin.as_string().as_deref() == Some(expected))?;
    let wall = js_sys::Date::now();
    let elapsed = monotonic().map_err(|_| ())?;
    ensure(wall.is_finite() && wall > 0.0 && elapsed.is_finite() && elapsed >= 0.0)?;
    Ok(Clock { wall, elapsed })
}

macro_rules! admission {
    ($host:ident) => {
        #[wasm_bindgen]
        impl $host {
            #[wasm_bindgen(js_name=g3Identity)]
            pub fn g3_identity(&mut self) -> std::result::Result<String, JsValue> {
                if clock().is_err() {
                    self.cancel_g3();
                    return Err(REFUSED.into());
                }
                let owner = Public::owner(self.inner.as_ref().ok_or(REFUSED)?);
                Ok(Identity::new(&owner).descriptor(&owner).to_string())
            }
            #[wasm_bindgen(js_name=cancelG3)]
            pub fn cancel_g3(&mut self) {
                self.g3.pending = None;
            }
            #[wasm_bindgen(js_name=prepareG3)]
            pub fn prepare_g3(
                &mut self,
                policy: &str,
                state: &str,
                intent: &str,
            ) -> std::result::Result<String, JsValue> {
                self.cancel_g3();
                let mut run = || -> Result<String> {
                    let now = clock()?;
                    let pin = option_env!("CASTALIA_G3_POLICY_SHA256").ok_or(())?;
                    let preview = self.g3.prepare(
                        self.inner.as_ref().ok_or(())?,
                        [policy, state, intent],
                        pin,
                        now,
                    )?;
                    now.live(clock()?)?;
                    Ok(preview)
                };
                let result = run();
                if result.is_err() {
                    self.cancel_g3();
                }
                result.map_err(|_| REFUSED.into())
            }
            #[wasm_bindgen(js_name=approveG3)]
            pub fn approve_g3(
                &mut self,
                token: &str,
                consent: &str,
                policy: &str,
                state: &str,
                intent: &str,
            ) -> std::result::Result<String, JsValue> {
                let mut run = || -> Result<String> {
                    let start = self.g3.pending.as_ref().ok_or(())?.started;
                    let now = clock()?;
                    let output = self.g3.approve(
                        self.inner.as_ref().ok_or(())?,
                        token,
                        consent,
                        [policy, state, intent],
                        now,
                    )?;
                    start.live(clock()?)?;
                    Ok(output)
                };
                let result = run();
                self.cancel_g3();
                result.map_err(|_| REFUSED.into())
            }
        }
    };
}
#[cfg(feature = "g3-web")]
admission!(WebWalletCustody);
#[cfg(feature = "g3-chrome")]
admission!(WasmWallet);
