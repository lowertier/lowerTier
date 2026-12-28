export const DEFAULT_NAME = "challenges.cloudflare.com";
export const DEFAULT_PATH = "/lowertier-transport";
export type Override = {
  peer: string;
  port?: number;
  server_name?: string;
  http_host?: string;
  wss_path?: string;
  sni_routing?: boolean;
  via_cdn?: boolean;
};
export function validPort(value: string) {
  return /^\d{1,5}$/.test(value) && Number(value) > 0 && Number(value) <= 65535;
}
export function validName(value: string) {
  return (
    value.length <= 253 &&
    !/^\d+(\.\d+)*$/.test(value) &&
    value.split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
  );
}
export function validPath(value: string) {
  return /^\/[^?#\\\s\x00-\x1f]{1,255}$/.test(value) && new URL("wss://localhost" + value).pathname === value;
}
export function validHost(value: string, portRequired = false) {
  if (!value || /[\s/?#@\\]/.test(value)) return false;
  try {
    const u = new URL("https://" + value);
    const port = value.match(/\]?:([0-9]+)$/)?.[1];
    return !!u.hostname && !value.endsWith(":") && (port ? validPort(port) : !portRequired);
  } catch {
    return false;
  }
}
export function setPort(uris: string[], port: string, local: boolean) {
  if (!validPort(port)) throw new Error("Use a port from 1 to 65535.");
  const urls = uris.map((uri) => new URL(uri));
  return urls.map((u, i) => {
    if (!["quic:", "h2:", "wss:"].includes(u.protocol)) return uris[i];
    // H2 and WSS each own a TCP socket. A proxy can share the advertised port.
    if (
      local &&
      u.protocol === "h2:" &&
      urls.some(
        (other) =>
          other.protocol === "wss:" &&
          (u.hostname === other.hostname || [u.hostname, other.hostname].some((h) => ["0.0.0.0", "[::]"].includes(h))),
      )
    ) {
      if (Number(u.port) === Number(port)) u.port = Number(port) === 11010 ? "11012" : "11010";
    } else u.port = port;
    return u.href;
  });
}
export function replaceOverride(rows: Override[], key: string, value?: Override) {
  const rest = rows.filter((row) => row.peer !== key);
  if (value) rest.push(value);
  return rest.length ? rest : null;
}
export function describeEndpoint(uri: string) {
  try {
    const u = new URL(uri);
    const ws = u.protocol === "wss:";
    if (!ws && !["quic:", "h2:"].includes(u.protocol)) return "";
    const cdn = ws && ["proxy", "cdn"].includes(u.searchParams.get("via") ?? "");
    const name = u.searchParams.get("sni") || (cdn ? u.hostname : DEFAULT_NAME);
    const port = u.port || (ws ? "443" : u.protocol === "h2:" ? "11010" : "11012");
    const path = ws ? (u.pathname === "/" ? DEFAULT_PATH : u.pathname) : "";
    return [
      u.protocol.slice(0, -1).toUpperCase(),
      name + ":" + port + path,
      u.searchParams.get("host"),
      cdn && "CDN",
      ["true", "1"].includes(u.searchParams.get("sni_routing") ?? "") && "SNI routing",
    ]
      .filter(Boolean)
      .join(" · ");
  } catch {
    return "";
  }
}
