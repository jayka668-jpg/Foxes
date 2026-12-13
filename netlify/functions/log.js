let torSet = null, torExp = 0;

exports.handler = async (event) => {
  const cors = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Content-Type": "application/json",
  };
  if (event.httpMethod === "OPTIONS") return { statusCode: 204, headers: cors, body: "" };

  const h = event.headers || {};
  const exitIp = h["x-nf-client-connection-ip"] || String(h["x-forwarded-for"] || "").split(",")[0].trim() || "Unknown";
  const ua = h["user-agent"] || "Unknown";

  let body = {};
  if (event.httpMethod === "POST" && event.body) {
    try { body = JSON.parse(event.body); } catch {}
  }

  const url = body.url || event.rawUrl || "https://asuka.qd.je/";
  const ref = body.referer || h["referer"] || "直接访问";
  const tz = body.tz || "未知时区";
  const lang = body.lang || "未知语言";
  const ips = Array.isArray(body.ips) ? body.ips : [];
  const realIps = [...new Set(ips.filter((i) => i && i !== exitIp))];

  const [exitGeo, realGeo, isTor] = await Promise.all([
    getGeo(exitIp),
    realIps[0] ? getGeo(realIps[0]) : null,
    checkTor(exitIp),
  ]);

  const t = new Date(Date.now() + 28800000).toISOString().replace("T", " ").slice(0, 19).replace(/-/g, "/");
  let path = "/";
  try { path = new URL(url).pathname || "/"; } catch {}
  const tag = isTor ? " [🧅Tor出口节点]" : exitGeo.risk;

  const msg = [
    `🚨 ${path} 访问告警`,
    `📍 出口 IP: ${exitIp}${tag}`,
    `🕵️ 真实 IP: ${realIps.length ? realIps.join(", ") : "未检测到泄露 (可能全局VPN/Tor)"}`,
    `🧭 真实 IP 归属: ${(realGeo || exitGeo).region}`,
    `🗺️ 出口地区: ${exitGeo.region}`,
    `🏢 出口网络: ${exitGeo.isp}`,
    `🕒 访客环境: ${tz} · ${lang}`,
    `🌐 网址: ${url}`,
    `🔗 来源: ${ref}`,
    `🖥️ 设备: ${ua}`,
    `⏰ 时间: ${t} (UTC+8)`,
  ].join("\n");

  const token = process.env.TG_BOT_TOKEN;
  const chatId = process.env.TG_CHAT_ID;
  if (token && chatId) {
    await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: chatId, text: msg, disable_web_page_preview: true }),
    });
  }

  return { statusCode: 200, headers: cors, body: '{"ok":true}' };
};

async function checkTor(ip) {
  try {
    if (!torSet || Date.now() > torExp) {
      const txt = await (await fetch("https://check.torproject.org/torbulkexitlist", { signal: AbortSignal.timeout(2000) })).text();
      torSet = new Set(txt.split(/\s+/).filter(Boolean));
      torExp = Date.now() + 600000;
    }
    return torSet.has(ip);
  } catch { return false; }
}

async function getGeo(ip) {
  const [a, p, i9, bd] = await Promise.all([
    fetch(`http://ip-api.com/json/${encodeURIComponent(ip)}?lang=zh-CN&fields=status,country,countryCode,regionName,city,district,isp,org,as,proxy,hosting`, { signal: AbortSignal.timeout(2500) }).then((r) => r.json()).catch(() => null),
    fetch(`https://whois.pconline.com.cn/ipJson.jsp?ip=${encodeURIComponent(ip)}&json=true`, { signal: AbortSignal.timeout(2500) }).then(async (r) => JSON.parse(new TextDecoder("gbk").decode(await r.arrayBuffer()))).catch(() => null),
    fetch(`https://ip9.com.cn/get?ip=${encodeURIComponent(ip)}`, { signal: AbortSignal.timeout(2500) }).then((r) => r.json()).catch(() => null),
    fetch(`https://opendata.baidu.com/api.php?co=&resource_id=6006&oe=utf8&query=${encodeURIComponent(ip)}`, { signal: AbortSignal.timeout(2500) }).then((r) => r.json()).catch(() => null),
  ]);

  const risk = a?.proxy || a?.hosting ? " [⚠️疑似VPN/代理/机房]" : "";
  const bdLoc = bd?.data?.[0]?.location || "";
  const isCN = a?.countryCode === "CN" || i9?.data?.country_code === "cn" || (p?.pro && !p?.err) || bdLoc.includes("省") || bdLoc.includes("市");

  if (isCN) {
    const prov = p?.pro || i9?.data?.prov || a?.regionName || "";
    const city = p?.city || i9?.data?.city || a?.city || "";
    const dist = p?.region || a?.district || "";
    const ispName = i9?.data?.isp || (p?.addr ? p.addr.split(" ").slice(1).join(" ") : "") || a?.isp || "";
    const parts = [...new Set(["中国", prov, city, dist].filter(Boolean))];
    const reg = (dist ? parts.join(" / ") : (bdLoc ? `中国 / ${bdLoc}` : parts.join(" / "))) + (ispName && !bdLoc.includes(ispName) ? ` · ${ispName}` : "");
    const isp = a?.as ? `${a.as}${ispName ? " · " + ispName : ""}` : ispName || "未知";
    return { region: reg, isp, risk };
  }

  if (a?.status === "success") {
    const reg = [a.country, a.regionName, a.city, a.district].filter(Boolean).join(" / ") + (a.isp ? ` · ${a.isp}` : "");
    return { region: reg, isp: a.as ? `${a.as}${a.isp ? " · " + a.isp : ""}` : "未知", risk };
  }

  if (i9?.ret === 200 && i9.data) {
    const d = i9.data;
    const reg = [...new Set([d.country, d.prov, d.city].filter(Boolean))].join(" / ") + (d.isp ? ` · ${d.isp}` : "");
    return { region: reg, isp: d.isp || "未知", risk };
  }

  return { region: "未知", isp: "未知", risk: "" };
}
