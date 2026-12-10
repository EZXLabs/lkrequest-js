//! Captured ClientHellos: what `TlsProfile.extract()` makes of one, an editable profile with the
//! fields it was built from and the policies a single capture cannot establish; and
//! `TlsMirror`, which sends one again byte for byte, its key shares aside.
//!
//! Ported from lkrequest-py's `src/capture.rs`.

use bytes::Bytes;
use lkprofile::{TlsMirrorOptions, TlsMirrorReport, TlsMirrorScope};
use lkrequest::lktls::profile::types::TlsClientHelloStyle;
use napi_derive::napi;

use crate::bridge::buffer::{ExternalBytes, JsBytes};
use crate::error::invalid_arg;
use crate::fingerprint::tls::NativeTlsProfile;
use crate::fingerprint::u16_list;

/// One extension of a captured ClientHello.
#[napi(object, object_from_js = false)]
pub struct NativeParsedExtension {
    /// The extension's code point.
    pub extension_type: u16,
    /// The payload as sent.
    #[napi(ts_type = "Buffer")]
    pub data: ExternalBytes,
}

/// A ClientHello's fields as captured, GREASE values and extension order included.
#[napi(object, object_from_js = false)]
pub struct NativeParsedClientHello {
    /// `legacy_version` of the ClientHello, `0x0303` for TLS 1.2 and 1.3.
    pub protocol_version: u16,
    /// Length of the legacy session ID.
    pub session_id_length: u8,
    /// Cipher suite code points.
    pub cipher_suites: Vec<u16>,
    /// Compression methods.
    pub compression_methods: Vec<u8>,
    /// Extensions, in wire order.
    pub extensions: Vec<NativeParsedExtension>,
}

/// A field of an extracted profile that one capture cannot establish, and why.
#[napi(object, object_from_js = false)]
pub struct NativeProfileExtractionNote {
    /// The profile field, such as `trust_anchor_ids.shuffle` or `extensions.0xfe0d`.
    pub field: String,
    /// Why it needs review.
    pub reason: String,
}

/// One captured ClientHello taken apart.
#[napi(object, object_from_js = false)]
pub struct NativeTlsProfileExtraction {
    /// The editable profile.
    pub profile: NativeTlsProfile,
    /// The fields it was built from.
    pub observed: NativeParsedClientHello,
    /// What one capture cannot establish.
    pub requires_review: Vec<NativeProfileExtractionNote>,
}

/// Takes one captured ClientHello apart, bare or in its complete TLS records: an editable
/// profile (as `fromClientHello` builds it, but with the trust anchor IDs as a list), the fields
/// it was built from and what one capture cannot establish.
#[napi(catch_unwind)]
pub fn extract_tls_profile(
    #[napi(ts_arg_type = "Uint8Array")] data: JsBytes,
    name: Option<String>,
) -> napi::Result<NativeTlsProfileExtraction> {
    let extraction = lkprofile::extract_tls_profile(name.as_deref().unwrap_or("captured"), &data.0)
        .map_err(|err| invalid_arg(format!("cannot parse the ClientHello: {err}")))?;
    let observed = extraction.observed;
    Ok(NativeTlsProfileExtraction {
        profile: NativeTlsProfile {
            inner: extraction.profile,
        },
        observed: NativeParsedClientHello {
            protocol_version: observed.protocol_version,
            session_id_length: observed.session_id_length,
            cipher_suites: observed.cipher_suites,
            compression_methods: observed.compression_methods,
            extensions: observed
                .extensions
                .into_iter()
                .map(|extension| NativeParsedExtension {
                    extension_type: extension.extension_type,
                    data: ExternalBytes(Bytes::from(extension.data)),
                })
                .collect(),
        },
        requires_review: extraction
            .requires_review
            .into_iter()
            .map(|note| NativeProfileExtractionNote {
                field: note.field,
                reason: note.reason,
            })
            .collect(),
    })
}

/// Options of `TlsMirror.fromClientHello()`.
#[napi(object, object_to_js = false)]
pub struct NativeTlsMirrorOptions {
    /// The host the client will connect to, which must be the capture's SNI.
    pub hostname: String,
    /// Profile name (default `mirror`).
    pub name: Option<String>,
    /// `client_hello` (default) or `initial_records`.
    #[napi(ts_type = "\"client_hello\" | \"initial_records\"")]
    pub scope: Option<String>,
    /// The TLS stack whose handshake rules apply (default `generic`).
    #[napi(
        ts_type = "\"generic\" | \"chromium_boringssl\" | \"firefox_nss\" | \"safari_cfnetwork\" | \"java_jsse\""
    )]
    pub client_hello_style: Option<String>,
    /// Other evidence shows that the capture's ECH extension is GREASE.
    pub confirmed_ech_grease: Option<bool>,
    /// Extension types lkrequest does not know that are the same on every connection.
    pub confirmed_static_extensions: Option<Vec<u32>>,
}

/// A byte range of the handshake that a mirrored ClientHello may change.
#[napi(object, object_from_js = false)]
pub struct NativeAllowedTlsChange {
    /// The field, such as `key_share.entries[1].key_exchange`.
    pub field: String,
    /// Offset in the handshake message, its four-byte header included.
    pub offset: u32,
    /// Length in bytes.
    pub length: u32,
    /// Why it may change.
    pub reason: String,
}

/// What preparing a mirror established.
#[napi(object, object_from_js = false)]
pub struct NativeTlsMirrorReport {
    /// The scope asked for.
    #[napi(ts_type = "\"client_hello\" | \"initial_records\"")]
    pub requested_scope: String,
    /// Whether the capture came as TLS records rather than a bare handshake.
    pub source_has_records: bool,
    /// The byte ranges a handshake may change: the key shares' public keys.
    pub allowed_changes: Vec<NativeAllowedTlsChange>,
}

/// What a check of outbound bytes against the capture found.
#[napi(object, object_from_js = false)]
pub struct NativeTlsMirrorVerification {
    /// The mirror's report.
    pub report: NativeTlsMirrorReport,
    /// The scope the bytes were checked at.
    #[napi(ts_type = "\"client_hello\" | \"initial_records\"")]
    pub verified_scope: String,
    /// Handshake offsets whose bytes differ from the capture, all inside the allowed changes.
    pub changed_offsets: Vec<u32>,
}

/// A captured ClientHello prepared to be sent again as it is, but for fresh key shares, on new
/// TCP connections to the host it was captured for.
#[napi]
pub struct NativeTlsMirror {
    inner: lkprofile::TlsMirror,
}

#[napi]
impl NativeTlsMirror {
    /// Checks a capture against what strict mirroring supports and builds the profile that
    /// sends it.
    #[napi(factory, catch_unwind)]
    pub fn from_client_hello(
        #[napi(ts_arg_type = "Uint8Array")] data: JsBytes,
        options: NativeTlsMirrorOptions,
    ) -> napi::Result<Self> {
        let mirror_options = TlsMirrorOptions {
            scope: options
                .scope
                .as_deref()
                .map(mirror_scope)
                .transpose()?
                .unwrap_or_default(),
            client_hello_style: options
                .client_hello_style
                .as_deref()
                .map(hello_style)
                .transpose()?
                .unwrap_or_default(),
            confirmed_ech_grease: options.confirmed_ech_grease.unwrap_or(false),
            confirmed_static_extensions: u16_list(
                options
                    .confirmed_static_extensions
                    .as_deref()
                    .unwrap_or_default(),
                "confirmedStaticExtensions",
            )?,
        };
        let name = options.name.as_deref().unwrap_or("mirror");
        lkprofile::mirror_tls_client_hello(name, &data.0, &options.hostname, mirror_options)
            .map(|inner| Self { inner })
            .map_err(|err| invalid_arg(format!("cannot mirror the ClientHello: {err}")))
    }

    /// The profile that sends the capture, a fresh copy on every access.
    #[napi(getter)]
    pub fn profile(&self) -> NativeTlsProfile {
        NativeTlsProfile {
            inner: self.inner.profile().clone(),
        }
    }

    /// What preparing the mirror established.
    #[napi(getter)]
    pub fn report(&self) -> NativeTlsMirrorReport {
        native_report(self.inner.report())
    }

    /// Checks bytes a client sent against the capture; throws unless they differ from it only
    /// where the report allows.
    #[napi(catch_unwind)]
    pub fn verify_outbound(
        &self,
        #[napi(ts_arg_type = "Uint8Array")] data: JsBytes,
    ) -> napi::Result<NativeTlsMirrorVerification> {
        let verification = self
            .inner
            .verify_outbound(&data.0)
            .map_err(|err| invalid_arg(format!("cannot verify the outbound ClientHello: {err}")))?;
        Ok(NativeTlsMirrorVerification {
            report: native_report(&verification.report),
            verified_scope: mirror_scope_name(verification.verified_scope).to_owned(),
            changed_offsets: verification
                .changed_offsets
                .into_iter()
                .map(saturating_u32)
                .collect(),
        })
    }
}

/// A mirror scope by the name upstream serializes it with.
fn mirror_scope(name: &str) -> napi::Result<TlsMirrorScope> {
    match name {
        "client_hello" => Ok(TlsMirrorScope::ClientHello),
        "initial_records" => Ok(TlsMirrorScope::InitialRecords),
        _ => Err(invalid_arg(format!(
            "unknown mirror scope {name:?}; expected client_hello or initial_records"
        ))),
    }
}

/// The name `mirror_scope` takes for a scope.
fn mirror_scope_name(scope: TlsMirrorScope) -> &'static str {
    match scope {
        TlsMirrorScope::ClientHello => "client_hello",
        TlsMirrorScope::InitialRecords => "initial_records",
    }
}

/// A ClientHello style by the name upstream serializes it with.
fn hello_style(name: &str) -> napi::Result<TlsClientHelloStyle> {
    match name {
        "generic" => Ok(TlsClientHelloStyle::Generic),
        "chromium_boringssl" => Ok(TlsClientHelloStyle::ChromiumBoringssl),
        "firefox_nss" => Ok(TlsClientHelloStyle::FirefoxNss),
        "safari_cfnetwork" => Ok(TlsClientHelloStyle::SafariCfnetwork),
        "java_jsse" => Ok(TlsClientHelloStyle::JavaJsse),
        _ => Err(invalid_arg(format!(
            "unknown ClientHello style {name:?}; expected generic, chromium_boringssl, \
             firefox_nss, safari_cfnetwork or java_jsse"
        ))),
    }
}

/// A mirror report for JavaScript.
fn native_report(report: &TlsMirrorReport) -> NativeTlsMirrorReport {
    NativeTlsMirrorReport {
        requested_scope: mirror_scope_name(report.requested_scope).to_owned(),
        source_has_records: report.source_has_records,
        allowed_changes: report
            .allowed_changes
            .iter()
            .map(|change| NativeAllowedTlsChange {
                field: change.field.clone(),
                offset: saturating_u32(change.offset),
                length: saturating_u32(change.length),
                reason: change.reason.clone(),
            })
            .collect(),
    }
}

/// An offset or length within a handshake message, which never reaches `u32::MAX`: the message
/// length field has 24 bits.
fn saturating_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}
