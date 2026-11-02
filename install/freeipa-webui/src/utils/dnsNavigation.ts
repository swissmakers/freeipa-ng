/** Reverse lookup owner for IPv4/IPv6, including compressed and mapped IPv6. */
export const reverseDnsName = (address: string): string | undefined => {
  const ipv4 = (value: string) => {
    const parts = value.split(".");
    return parts.length === 4 &&
      parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)
      ? parts.map(Number)
      : undefined;
  };
  const v4 = ipv4(address);
  if (v4) return [...v4].reverse().join(".") + ".in-addr.arpa.";
  let value = address.toLowerCase();
  if (value.includes(".")) {
    const last = value.lastIndexOf(":");
    const tail = ipv4(value.slice(last + 1));
    if (!tail) return undefined;
    value =
      value.slice(0, last + 1) +
      ((tail[0] << 8) + tail[1]).toString(16) +
      ":" +
      ((tail[2] << 8) + tail[3]).toString(16);
  }
  const halves = value.split("::");
  if (halves.length > 2) return undefined;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (![...left, ...right].every((p) => /^[0-9a-f]{1,4}$/.test(p)))
    return undefined;
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return undefined;
  const expanded = [...left, ...Array<string>(missing).fill("0"), ...right];
  return (
    expanded
      .map((p) => p.padStart(4, "0"))
      .join("")
      .split("")
      .reverse()
      .join(".") + ".ip6.arpa."
  );
};

export const dnsRecordPath = (name: string, zones: string[]) => {
  const absolute = name.toLowerCase().replace(/\.$/, "") + ".";
  const zone = zones
    .map((z) => z.toLowerCase().replace(/\.$/, "") + ".")
    .filter((z) => absolute === z || absolute.endsWith("." + z))
    .sort((a, b) => b.length - a.length)[0];
  if (!zone) return undefined;
  const owner = absolute === zone ? "@" : absolute.slice(0, -zone.length - 1);
  return `/dns-zones/${encodeURIComponent(zone)}/dns-records/${encodeURIComponent(owner)}`;
};
