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
  const [a, v] = await Promise.all([
    fetch(`http://ip-api.com/json/${encodeURIComponent(ip)}?lang=zh-CN&fields=status,country,countryCode,regionName,city,district,isp,org,as,proxy,hosting`).then((r) => r.json()).catch(() => null),
    fetch(`https://api.vore.top/api/IPdata?ip=${encodeURIComponent(ip)}`).then((r) => r.json()).catch(() => null),
  ]);
  const risk = a?.proxy || a?.hosting ? " [⚠️疑似VPN/代理/机房]" : "";
  if (v?.code === 200 && v.ipdata && (a?.countryCode === "CN" || !a || a.status !== "success")) {
    const d = v.ipdata;
    const reg = ["中国", d.info1, d.info2, d.info3].filter(Boolean).join(" / ") + (d.isp ? ` · ${d.isp}` : "");
    return { region: reg, isp: a?.as || d.isp || "未知", risk };
  }
  if (a?.status === "success") {
    const reg = [a.country, a.regionName, a.city, a.district].filter(Boolean).join(" / ") + (a.isp ? ` · ${a.isp}` : "");
    return { region: reg, isp: a.as ? `${a.as}${a.isp ? " · " + a.isp : ""}` : "未知", risk };
  }
  return { region: "未知", isp: "未知", risk: "" };
}
