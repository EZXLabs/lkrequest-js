import type { NativeTlsMirror } from "../native/index.cjs";
import { TlsProfile } from "./fingerprint.js";
import { native } from "./internal/native.js";
import { callNative } from "./internal/native-error.js";

/**
 * How much of a capture a {@link TlsMirror} keeps: `"client_hello"`, every byte of the handshake
 * message; `"initial_records"`, its TLS record headers and fragmentation as well.
 */
export type TlsMirrorScope = "client_hello" | "initial_records";

/** The TLS stack whose handshake rules a mirrored ClientHello follows. */
export type TlsClientHelloStyle =
  | "generic"
  | "chromium_boringssl"
  | "firefox_nss"
  | "safari_cfnetwork"
  | "java_jsse";

/** Options of {@link TlsMirror.fromClientHello}. */
export interface TlsMirrorOptions {
  /**
   * The host the client will connect to. It must be the server name (SNI) in the capture, or an
   * IP address for a capture without one.
   */
  readonly hostname: string;
  /** Name of the profile, for diagnostics (default `"mirror"`). */
  readonly name?: string;
  /**
   * `"client_hello"` (default) or `"initial_records"`, which takes the capture as TLS records
   * rather than a bare handshake message.
   */
  readonly scope?: TlsMirrorScope;
  /** The TLS stack whose handshake rules apply (default `"generic"`). */
  readonly clientHelloStyle?: TlsClientHelloStyle;
  /**
   * Required for a capture with ECH, and to be set only when other evidence shows that its ECH
   * is GREASE: the bytes alone cannot tell, and real ECH cannot be mirrored.
   */
  readonly confirmedEchGrease?: boolean;
  /** Types of extensions lkrequest does not know that are the same on every connection. */
  readonly confirmedStaticExtensions?: readonly number[];
}

/** A byte range of the handshake message that a mirrored ClientHello may change. */
export interface AllowedTlsChange {
  /** The field, such as `"key_share.entries[1].key_exchange"`. */
  readonly field: string;
  /** Offset in the handshake message, counted from its four-byte header. */
  readonly offset: number;
  /** Length in bytes. */
  readonly length: number;
  /** Why it may change. */
  readonly reason: string;
}

/** What preparing a {@link TlsMirror} established. */
export interface TlsMirrorReport {
  /** The scope asked for. */
  readonly requestedScope: TlsMirrorScope;
  /** Whether the capture came as TLS records rather than a bare handshake message. */
  readonly sourceHasRecords: boolean;
  /** The byte ranges a handshake may change: the public keys of the key shares. */
  readonly allowedChanges: readonly AllowedTlsChange[];
}

/** What {@link TlsMirror.verifyOutbound} found. */
export interface TlsMirrorVerification {
  /** The mirror's report. */
  readonly report: TlsMirrorReport;
  /** The scope the bytes were checked at, the one asked for. */
  readonly verifiedScope: TlsMirrorScope;
  /** Offsets in the handshake message whose bytes differ from the capture. */
  readonly changedOffsets: readonly number[];
}

/**
 * A captured ClientHello prepared to be sent again as it was, its key shares aside, on new TCP
 * connections to the host it was captured for.
 *
 * Give {@link TlsMirror.profile} to a client as `tlsProfile`: every handshake then sends the
 * captured bytes, ClientRandom, session ID, GREASE values, padding and extension order included,
 * except the public keys of the key shares, which are generated afresh with private keys the TLS
 * engine keeps. Certificates are verified as usual. Every connection sends the same ClientRandom
 * and session ID, so a server can link them.
 *
 * The capture is one ClientHello, as {@link TlsProfile.fromClientHello} takes it. Preparing
 * throws a `TypeError` (`ERR_LK_INVALID_CONFIG`) for a capture strict mirroring cannot send, such
 * as one offering a pre-shared key or early data, one with delegated credentials, unconfirmed ECH
 * or an extension lkrequest does not know, or one whose server name is not `hostname`.
 *
 * A client given the profile throws when it also has `tls.trustAnchorIds`, and fails a request
 * that would change the ClientHello: one to another host, one whose ALPN differs from the
 * capture's (over an `http1_only` session, for instance), or one with `randomize` or
 * `sessionResumption` turning on what the capture does not have. As `quicFingerprint` it fails
 * every HTTP/3 connection, and a server that answers with a HelloRetryRequest fails the
 * handshake.
 *
 * @example
 * ```ts
 * const mirror = TlsMirror.fromClientHello(captured, {
 *   hostname: "example.com",
 *   confirmedEchGrease: true, // Chrome's ECH extension is GREASE unless the site offers ECH
 * });
 * const client = new Client({ tlsProfile: mirror.profile });
 * ```
 */
export class TlsMirror {
  readonly #native: NativeTlsMirror;

  /** Mirrors come from the static factory. */
  private constructor(nativeMirror: NativeTlsMirror) {
    this.#native = nativeMirror;
  }

  /**
   * Checks a captured ClientHello against what strict mirroring supports and prepares the
   * profile that sends it again.
   */
  static fromClientHello(data: Uint8Array, options: TlsMirrorOptions): TlsMirror {
    const { confirmedStaticExtensions, ...rest } = options;
    const nativeOptions = {
      ...rest,
      ...(confirmedStaticExtensions !== undefined && {
        confirmedStaticExtensions: [...confirmedStaticExtensions],
      }),
    };
    return new TlsMirror(
      callNative(() => native.NativeTlsMirror.fromClientHello(data, nativeOptions)),
    );
  }

  /** The profile that sends the capture, for `tlsProfile`; a new instance on every access. */
  get profile(): TlsProfile {
    return TlsProfile.fromNative(this.#native.profile);
  }

  /** What preparing the mirror established. */
  get report(): TlsMirrorReport {
    return this.#native.report;
  }

  /**
   * Checks bytes a client sent on a connection, such as the first flight seen by a relay,
   * against the capture. Throws a `TypeError` (`ERR_LK_INVALID_CONFIG`) when they differ from it
   * outside {@link TlsMirrorReport.allowedChanges}, or, for the `"initial_records"` scope, when
   * their records differ from the capture's or they are a bare handshake message.
   */
  verifyOutbound(data: Uint8Array): TlsMirrorVerification {
    return callNative(() => this.#native.verifyOutbound(data));
  }
}
