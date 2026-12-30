// A configuration profile that sets this resolver system-wide on iOS, iPadOS and macOS.

const escapeXml = (s: string) =>
  s.replace(/[<>&'"]/g, (c) => `&#${c.charCodeAt(0)};`);

/** A stable UUID per resolver, so installing the profile again replaces the old one. */
async function uuidFor(text: string): Promise<string> {
  const hash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)),
  );
  hash[6] = (hash[6] & 0x0f) | 0x80;
  hash[8] = (hash[8] & 0x3f) | 0x80;
  const hex = [...hash.subarray(0, 16)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
  return hex.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
}

export async function appleProfile(
  serverUrl: string,
  hostname: string,
): Promise<Response> {
  const [payloadId, profileId] = await Promise.all([
    uuidFor(`dns:${hostname}`),
    uuidFor(`profile:${hostname}`),
  ]);
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadIdentifier</key><string>${escapeXml(hostname)}.profile</string>
  <key>PayloadUUID</key><string>${profileId}</string>
  <key>PayloadDisplayName</key><string>uBlock DNS</string>
  <key>PayloadDescription</key><string>Sends DNS lookups to ${escapeXml(hostname)}, which blocks ads and trackers.</string>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key><string>com.apple.dnsSettings.managed</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>PayloadIdentifier</key><string>${escapeXml(hostname)}.dns</string>
      <key>PayloadUUID</key><string>${payloadId}</string>
      <key>PayloadDisplayName</key><string>uBlock DNS</string>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key><string>HTTPS</string>
        <key>ServerURL</key><string>${escapeXml(serverUrl)}</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>
`;
  return new Response(xml, {
    headers: {
      "content-type": "application/x-apple-aspen-config",
      "content-disposition": 'attachment; filename="ublock-dns.mobileconfig"',
      "cache-control": "no-store",
    },
  });
}
