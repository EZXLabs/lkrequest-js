import { beforeAll, describe, expect, it } from "vitest";
import {
  type ClientOptions,
  ExtensionType,
  PresetBundle,
  type SessionOptions,
  TlsError,
  TlsMirror,
  type TlsMirrorOptions,
  type TlsMirrorScope,
  TlsProfile,
} from "../src/index.js";
import {
  type ClientHello,
  startClientHelloRelay,
  startClientHelloServer,
} from "./support/client-hello.js";
import { h3Url, server, testClient } from "./support/clients.js";
import { expectInvalidConfig } from "./support/helpers.js";

// Captured ClientHellos. The captures are the ClientHellos lkrequest itself sends, caught by a
// local listener that hangs up once it has one (see client-hello.ts). Mirrored ones go to the
// test server through a relay that records what the client sent.

/** The name the captured ClientHellos are sent to; `connectTo` dials the listener. */
const HOST = "capture.lkrequest.test";

/** A ChangeCipherSpec record, as a client may send right after its ClientHello. */
const CHANGE_CIPHER_SPEC = Buffer.from([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

/** The ClientHello a client built with `options` sends to {@link HOST}. */
async function captureClientHello(options: ClientOptions): Promise<ClientHello> {
  const listener = await startClientHelloServer();
  try {
    const { port } = new URL(listener.url);
    const client = testClient({
      ...options,
      connectTo: { [`${HOST}:${port}`]: `127.0.0.1:${port}` },
    });
    const request = client.session().get(`https://${HOST}:${port}/`, { timeout: 5_000 });
    await expect(request).rejects.toThrow();
    const [hello] = listener.hellos;
    if (hello === undefined) throw new Error("no ClientHello arrived");
    return hello;
  } finally {
    await listener.close();
  }
}

/** One TLS handshake record carrying `fragment`. */
function record(fragment: Buffer): Buffer {
  const header = Buffer.from([0x16, 0x03, 0x01, 0x00, 0x00]);
  header.writeUInt16BE(fragment.length, 3);
  return Buffer.concat([header, fragment]);
}

/** What `TlsProfile.fromClientHello()` makes of `data`, as JSON. */
function profileOf(data: Uint8Array): Record<string, unknown> {
  return TlsProfile.fromClientHello(data, { name: "captured" }).toJSON();
}

/** An extension of a profile in its JSON form. */
interface ExtensionJson {
  readonly extension_type: number;
  readonly source: Record<string, unknown>;
}

/** The extensions of a profile's JSON. */
function extensionsOf(json: Record<string, unknown>): ExtensionJson[] {
  return json.extensions as ExtensionJson[];
}

/** A profile's JSON without its trust anchor IDs extension. */
function withoutTrustAnchors(json: Record<string, unknown>): Record<string, unknown> {
  const extensions = extensionsOf(json).filter(
    (extension) => extension.extension_type !== ExtensionType.TRUST_ANCHOR_IDS,
  );
  return { ...json, extensions };
}

/** Whether a code point is a GREASE value (RFC 8701). */
function isGrease(value: number): boolean {
  return (value & 0x0f0f) === 0x0a0a;
}

/** The extension types of a ClientHello in wire order, GREASE left out. */
function extensionOrder(hello: ClientHello): number[] {
  return hello.extensions.filter((type) => !isGrease(type));
}

/** The ClientHello of the chrome_158 preset, in one record. */
let chrome: ClientHello;

/** The chrome_158 ClientHello split across two TLS records. */
function splitChrome(): Buffer {
  return Buffer.concat([
    record(chrome.message.subarray(0, 100)),
    record(chrome.message.subarray(100)),
  ]);
}

/** A mirror of the chrome_158 ClientHello, whose ECH is GREASE, for {@link HOST}. */
function chromeMirror(options: Partial<TlsMirrorOptions> = {}, data = chrome.records): TlsMirror {
  return TlsMirror.fromClientHello(data, { hostname: HOST, confirmedEchGrease: true, ...options });
}

/** What a request sent through a relay to the test server got, and the ClientHello it sent. */
interface Relayed {
  readonly status: number;
  readonly hello: ClientHello | undefined;
}

/**
 * Sends a request to `host` with the mirror's profile, through a relay to the test server, whose
 * certificate covers every name under `lkrequest.test`.
 */
async function sendMirrored(
  mirror: TlsMirror,
  options: { client?: ClientOptions; session?: SessionOptions; host?: string } = {},
): Promise<Relayed> {
  const relay = await startClientHelloRelay(Number(new URL(server.url).port));
  try {
    const host = options.host ?? HOST;
    const client = testClient({
      tlsProfile: mirror.profile,
      connectTo: { [`${host}:${relay.port}`]: `127.0.0.1:${relay.port}` },
      ...options.client,
    });
    const res = await client
      .session(options.session)
      .get(`https://${host}:${relay.port}/get`, { timeout: 5_000 });
    return { status: res.status, hello: relay.hellos[0] };
  } finally {
    await relay.close();
  }
}

/** Offsets in the handshake message where `sent` differs from `captured`, both one record. */
function differingOffsets(sent: Buffer, captured: Buffer): number[] {
  const offsets: number[] = [];
  for (let index = 5; index < captured.length; index++) {
    if (sent[index] !== captured[index]) offsets.push(index - 5);
  }
  return offsets;
}

beforeAll(async () => {
  chrome = await captureClientHello({ preset: "chrome_158" });
});

describe("TlsProfile.fromClientHello()", () => {
  it("takes the ClientHello in its TLS records or as the bare handshake", () => {
    expect(chrome.records.length).toBe(5 + chrome.message.length);
    expect(profileOf(chrome.message)).toEqual(profileOf(chrome.records));
  });

  it("joins a ClientHello split across TLS records", () => {
    expect(profileOf(splitChrome())).toEqual(profileOf(chrome.records));
  });

  it("refuses a truncated ClientHello", () => {
    // Such as the first TCP segment of a ClientHello too large for one packet.
    expectInvalidConfig(() => TlsProfile.fromClientHello(chrome.records.subarray(0, 1_000)));
    expectInvalidConfig(() => TlsProfile.fromClientHello(chrome.message.subarray(0, -1)));
  });

  it("refuses bytes after the ClientHello", () => {
    const trailing = Buffer.concat([chrome.records, CHANGE_CIPHER_SPEC]);
    expectInvalidConfig(() => TlsProfile.fromClientHello(trailing));
  });
});

describe("TlsProfile.extract()", () => {
  it("keeps the trust anchor IDs as a list, in their captured order", () => {
    const { profile } = TlsProfile.extract(chrome.records);
    const anchors = extensionsOf(profile.toJSON()).find(
      (extension) => extension.extension_type === ExtensionType.TRUST_ANCHOR_IDS,
    );
    expect(chrome.trustAnchorIds?.length).toBeGreaterThan(0);
    expect(anchors?.source).toEqual({
      type: "trust_anchor_ids",
      ids: chrome.trustAnchorIds,
      shuffle: false,
    });
  });

  it("builds the profile fromClientHello() builds otherwise", () => {
    const { profile } = TlsProfile.extract(chrome.records, { name: "captured" });
    const legacy = profileOf(chrome.records);
    expect(withoutTrustAnchors(profile.toJSON())).toEqual(withoutTrustAnchors(legacy));
    const anchors = extensionsOf(legacy).find(
      (extension) => extension.extension_type === ExtensionType.TRUST_ANCHOR_IDS,
    );
    expect(anchors?.source.type).toBe("raw_bytes");
  });

  it("observes the ClientHello as it was sent", () => {
    const { observed } = TlsProfile.extract(chrome.message);
    expect(observed).toMatchObject({
      protocolVersion: 0x0303,
      sessionIdLength: 32,
      compressionMethods: [0],
    });
    // Chrome sends one GREASE cipher suite ahead of the preset's own.
    expect(observed.cipherSuites.filter(isGrease)).toHaveLength(1);
    expect(observed.cipherSuites.filter((suite) => !isGrease(suite))).toEqual(
      TlsProfile.preset("chrome_158").cipherSuites,
    );
    expect(observed.extensions.map((extension) => extension.extensionType)).toEqual(
      chrome.extensions,
    );
    const sni = observed.extensions.find(
      (extension) => extension.extensionType === ExtensionType.SNI,
    );
    // The list length, name type and name length come before the name.
    const name = Buffer.from(sni?.data ?? []).subarray(5);
    expect(name.toString()).toBe(HOST);
  });

  it("lists what one capture cannot establish", () => {
    const { requiresReview } = TlsProfile.extract(chrome.records);
    expect(requiresReview.map((note) => note.field)).toEqual(
      expect.arrayContaining([
        "tls_client_hello_style/randomization/session_resumption",
        "trust_anchor_ids.shuffle",
        "extensions.0xfe0d",
      ]),
    );
    for (const note of requiresReview) expect(note.reason).not.toBe("");
  });

  it("gives a profile that sends the captured extension order on every connection", async () => {
    const { profile } = TlsProfile.extract(chrome.records);
    const first = await captureClientHello({ tlsProfile: profile });
    const second = await captureClientHello({ tlsProfile: profile });
    expect(extensionOrder(first)).toEqual(extensionOrder(chrome));
    expect(extensionOrder(second)).toEqual(extensionOrder(chrome));
  });

  it("refuses what fromClientHello() refuses", () => {
    expectInvalidConfig(() => TlsProfile.extract(chrome.records.subarray(0, 1_000)));
    const trailing = Buffer.concat([chrome.records, CHANGE_CIPHER_SPEC]);
    expectInvalidConfig(() => TlsProfile.extract(trailing));
  });
});

describe("TlsMirror", () => {
  it("sends the captured ClientHello again, its key shares aside", async () => {
    const mirror = chromeMirror();
    const { status, hello } = await sendMirrored(mirror);
    expect(status).toBe(200);
    if (hello === undefined) throw new Error("the relay saw no ClientHello");
    expect(hello.records.length).toBe(chrome.records.length);
    const { verifiedScope, changedOffsets } = mirror.verifyOutbound(hello.records);
    expect(verifiedScope).toBe("client_hello");
    // Every other byte, the record header, ClientRandom and session ID included, is the capture's.
    expect(changedOffsets).toEqual(differingOffsets(hello.records, chrome.records));
    const allowed = (offset: number) =>
      mirror.report.allowedChanges.some(
        (change) => offset >= change.offset && offset < change.offset + change.length,
      );
    expect(changedOffsets.length).toBeGreaterThan(0);
    expect(changedOffsets.every(allowed)).toBe(true);
  });

  it("keeps the captured TLS records too with the initial_records scope", async () => {
    const split = splitChrome();
    const mirror = chromeMirror({ scope: "initial_records" }, split);
    const { status, hello } = await sendMirrored(mirror);
    expect(status).toBe(200);
    if (hello === undefined) throw new Error("the relay saw no ClientHello");
    expect(mirror.verifyOutbound(hello.records).verifiedScope).toBe("initial_records");
    expect(hello.records.length).toBe(split.length);
    // Both record headers, as captured.
    expect(hello.records.subarray(0, 5)).toEqual(split.subarray(0, 5));
    expect(hello.records.subarray(105, 110)).toEqual(split.subarray(105, 110));
  });

  it("reports the key shares a handshake replaces", () => {
    const { report } = chromeMirror();
    expect(report.requestedScope).toBe("client_hello");
    expect(report.sourceHasRecords).toBe(true);
    // X25519MLKEM768 and X25519, after the GREASE share.
    expect(report.allowedChanges.map((change) => [change.field, change.length])).toEqual([
      ["key_share.entries[1].key_exchange", 1216],
      ["key_share.entries[2].key_exchange", 32],
    ]);
    expect(chromeMirror({}, chrome.message).report.sourceHasRecords).toBe(false);
  });

  it("verifies outbound bytes against the capture", () => {
    const mirror = chromeMirror();
    expect(mirror.verifyOutbound(chrome.records).changedOffsets).toEqual([]);
    const altered = Buffer.from(chrome.records);
    // The first byte of the ClientRandom.
    altered.writeUInt8(altered.readUInt8(5 + 4 + 2) ^ 0xff, 5 + 4 + 2);
    expectInvalidConfig(() => mirror.verifyOutbound(altered));
  });

  it("wants the records it was asked to keep", () => {
    const mirror = chromeMirror({ scope: "initial_records" });
    expect(mirror.verifyOutbound(chrome.records).verifiedScope).toBe("initial_records");
    expectInvalidConfig(() => mirror.verifyOutbound(chrome.message));
    expectInvalidConfig(() => mirror.verifyOutbound(splitChrome()));
  });

  it.each([
    ["ECH not confirmed as GREASE", () => chromeMirror({ confirmedEchGrease: false }), /ECH/],
    ["another host", () => chromeMirror({ hostname: "other.lkrequest.test" }), /server_name/],
    [
      "records from a bare handshake",
      () => chromeMirror({ scope: "initial_records" }, chrome.message),
      /record boundaries/,
    ],
    [
      "an unknown scope",
      () => chromeMirror({ scope: "records" as TlsMirrorScope }),
      /unknown mirror scope/,
    ],
  ])("refuses to prepare a capture for %s", (_case, prepare, message) => {
    expectInvalidConfig(prepare);
    expect(prepare).toThrow(message);
  });

  it("refuses a capture with delegated credentials", async () => {
    const firefox = await captureClientHello({ preset: "firefox_156" });
    const prepare = () => chromeMirror({}, firefox.records);
    expectInvalidConfig(prepare);
    expect(prepare).toThrow(/delegated_credentials/);
  });

  it("cannot be combined with trust anchor ID negotiation", () => {
    const tlsProfile = chromeMirror().profile;
    expectInvalidConfig(() =>
      testClient({ tlsProfile, tls: { trustAnchorIds: { advertisement: "trusted" } } }),
    );
  });

  it.each([
    ["to another host", { host: "other.lkrequest.test" }, /server_name/],
    ["whose ALPN differs", { session: { preferredHttpVersion: "http1_only" } }, /ALPN/],
    ["that shuffles the extensions", { client: { randomize: "extension_order" } }, /randomization/],
    ["that offers resumption", { client: { sessionResumption: "chrome" } }, /resumption/],
  ] as const)(
    "fails a request %s rather than change the ClientHello",
    async (_case, options, message) => {
      const request = sendMirrored(chromeMirror(), options);
      await expect(request).rejects.toBeInstanceOf(TlsError);
      await expect(request).rejects.toThrow(message);
    },
  );

  it("fails HTTP/3 as the QUIC ClientHello", async () => {
    const client = testClient({
      quicFingerprint: chromeMirror().profile,
      quicProfile: "chrome_158",
    });
    const request = client
      .session({ preferredHttpVersion: "http3_only" })
      .get(h3Url("/get"), { timeout: 5_000 });
    await expect(request).rejects.toThrow(/TCP ClientHello captures cannot be used for QUIC/);
  });

  it("cannot stand in a PresetBundle, which describes a browser rather than one capture", () => {
    const bundle = PresetBundle.preset("chrome_158").toJSON() as { tls_profile: unknown };
    bundle.tls_profile = chromeMirror().profile.toJSON();
    expectInvalidConfig(() => PresetBundle.fromJSON(bundle));
    expect(() => PresetBundle.fromJSON(bundle)).toThrow(/client_hello_mirror/);
  });

  it("gives a profile whose JSON TlsProfile.fromJSON() refuses", () => {
    const json = chromeMirror().profile.toJSON();
    expect(json).toHaveProperty("client_hello_mirror");
    expectInvalidConfig(() => TlsProfile.fromJSON(json));
    expect(() => TlsProfile.fromJSON(JSON.stringify(json))).toThrow(/TlsMirror.fromClientHello/);
  });
});
