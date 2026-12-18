//! Remote OAuth loopback login controller, desktop worker, and browser opener capture.

mod callback_http;
mod desktop;
mod flow;
mod login;
mod opener;
mod protocol;
mod serve;

pub use login::{LoginArgs, login};
pub use opener::{capture_opener, should_dispatch_opener};
pub use serve::{CaptureMode, serve};
