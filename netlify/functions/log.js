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

  const t = new Date(Date.now() + 28800000).toISOString().replace("T", " ").slice(0, 19);
  const token = process.env.TG_BOT_TOKEN;
  const chatId = process.env.TG_CHAT_ID;

  if (body.type === "honeypot") {
    const exitGeo = await getGeo(exitIp);
    const hpLines = [
      `🍯 /admin/ 蜜罐表单捕获`,
      `👤 尝试账号：${body.user || "(空)"}`,
      `🔑 尝试密码：${body.pass || "(空)"}`,
      `📍 来源 IP：${exitIp}（${exitGeo.region}）`,
      `🖥️ 设备：${ua}`,
      `⏰ 时间：${t} (UTC+8)`,
    ];
    if (token && chatId) {
      await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: chatId, text: hpLines.join("\n"), disable_web_page_preview: true }),
      }).catch(() => {});
    }
    return { statusCode: 200, headers: cors, body: JSON.stringify({ ok: true }) };
  }

  const url = body.url || event.rawUrl || "https://asuka.qd.je/";
  const ref = body.referer || h["referer"] || "直接访问";
  const tz = body.tz || "未知时区";
  const lang = body.lang || "未知语言";
  const ips = Array.isArray(body.ips) ? body.ips : [];
    const isPub = (i) => i && i !== exitIp && !/^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|fc|fd|fe80)/i.test(i);
  const realIps = [...new Set(ips.filter(isPub))];
  const realIpMain = realIps.find((i) => !i.includes(":")) || realIps[0] || "";

  const [exitGeo, realGeo, exitTor, realTor] = await Promise.all([
    getGeo(exitIp),
    realIpMain ? getGeo(realIpMain) : null,
    checkTor(exitIp),
    realIpMain ? checkTor(realIpMain) : false,
  ]);

  const normProv = (r) => (r.split(" / ")[1] || "").replace(/(省|市|自治区|壮族|回族|维吾尔|特别行政区)/g, "");
  const isTor = Boolean(exitTor || realTor);
  const cnSplit = Boolean(exitGeo.isCN && realGeo?.isCN && normProv(exitGeo.region) && normProv(realGeo.region) && normProv(exitGeo.region) !== normProv(realGeo.region));
  const isSplitVpn = !isTor && ((!exitGeo.isCN && Boolean(realGeo?.isCN)) || cnSplit);
  const isGlobalVpn = !isTor && !isSplitVpn && !exitGeo.isCN && (exitGeo.isProxy || tz === "Asia/Shanghai" || /^zh/i.test(lang));
  const isVpn = isSplitVpn || isGlobalVpn;
  const isBotPool = !isTor && !isSplitVpn && exitGeo.isCN && (
    realIps.length >= 3 ||
    /Amazon|AWS|Alibaba|Tencent|Huawei|UCloud|ByteDance/i.test(exitGeo.isp)
  );


  let path = "/";
  try { path = new URL(url).pathname || "/"; } catch {}

  const lines = [`🚨 ${path} 访问告警`];

  if (isTor) {
    lines.push(
      `🧅 连接类型：Tor 匿名网络`,
      `📍 Tor 出口 IP：${exitIp}`,
      `🗺️ Tor 出口地区：${exitGeo.region}`,
      `🏢 Tor 出口网络：${exitGeo.isp}`,
      `🕵️ 真实 IP：${realIps.length ? realIps.join(", ") : "未检测到泄露"}`,
      ...(realGeo ? [`🧭 真实 IP 归属：${realGeo.region}`] : [])
    );
  } else if (isSplitVpn) {
    lines.push(
      `🔀 连接类型：分流 VPN / 代理`,
      `📍 VPN 出口 IP：${exitIp}`,
      `🗺️ VPN 出口地区：${exitGeo.region}`,
      `🏢 VPN 出口网络：${exitGeo.isp}`,
      `🕵️ 真实 IP：${realIps.join(", ")}`,
      ...(realGeo ? [`🧭 真实 IP 归属：${realGeo.region}`] : [])
    );
  } else if (isGlobalVpn) {
    lines.push(
      `🛡️ 连接类型：全局代理 / VPN`,
      `📍 全局代理出口 IP：${exitIp}`,
      `🗺️ 出口地区：${exitGeo.region}`,
      `🏢 出口网络：${exitGeo.isp}`
    );
    } else if (isBotPool) {
    lines.push(
      `🤖 连接类型：疑似云端爬虫 / 机房代理`,
      `📍 出口及代理池 IP：${[exitIp, ...realIps].join(", ")}`,
      `🧭 归属地：${exitGeo.region}`,
      `🏢 机房网络：${exitGeo.isp}`
    );
  } else {

    const allReal = [...new Set([exitIp, ...realIps])].join(", ");
    lines.push(
      `✅ 连接类型：直连真实 IP`,
      `🕵️ 真实 IP：${allReal}`,
      `🧭 真实 IP 归属：${(realGeo || exitGeo).region}`,
      `🏢 所属网络：${(realGeo || exitGeo).isp}`
    );
  }


  lines.push(
    `🕒 访客环境：${tz} · ${lang}`,
    ...(body.extra ? [`🔋 终端状态：${body.extra}`] : []),
    `🌐 网址：${url}`,
    `🔗 来源：${ref}`,
    `🖥️ 设备：${ua}`,
    `⏰ 时间：${t} (UTC+8)`
  );

  if (token && chatId) {
    await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: chatId, text: lines.join("\n"), disable_web_page_preview: true }),
    }).catch(() => {});
  }

  return {
    statusCode: 200,
    headers: cors,
    body: JSON.stringify({
      ok: true,
      ip: realIpMain || exitIp,
      exitIp,
      realIps,
      region: (realGeo || exitGeo).region,
      exitRegion: exitGeo.region,
      isp: (realGeo || exitGeo).isp,
      isCN: (realGeo || exitGeo).isCN,
      isTor,
      isVpn,
      isSplitVpn,
      dbg: (realGeo || exitGeo).dbg,

    }),
  };
};

async function checkTor(ip) {
  if (!ip || ip === "Unknown") return false;
  try {
    if (!torSet || Date.now() > torExp) {
      const r = await fetch("https://check.torproject.org/torbulkexitlist", { signal: AbortSignal.timeout(5000) });
      if (r.ok) {
        const txt = await r.text();
        const set = new Set(txt.split(/\s+/).filter(Boolean));
        if (set.size > 100) {
          torSet = set;
          torExp = Date.now() + 600000;
        }
      }
    }
    if (torSet && torSet.has(ip)) return true;
    const o = await getJson(`https://onionoo.torproject.org/details?search=${encodeURIComponent(ip)}&fields=flags,running`);
    return Boolean(o?.relays?.some((x) => x.running && x.flags?.includes("Exit")));
  } catch { return false; }
}

async function getJson(url) {
  try {
    const r = await fetch(url, {
      headers: { "User-Agent": "Mozilla/5.0" },
      signal: AbortSignal.timeout(6500),
    });
    return r.ok ? await r.json() : null;
  } catch { return null; }
}

async function getPconline(ip) {
  try {
    const r = await fetch(`https://whois.pconline.com.cn/ipJson.jsp?ip=${encodeURIComponent(ip)}&json=true`, {
      headers: { "User-Agent": "Mozilla/5.0" },
      signal: AbortSignal.timeout(6500),
    });
    const buf = await r.arrayBuffer();
    return JSON.parse(new TextDecoder("gbk").decode(buf));
  } catch { return null; }
}


async function getGeo(ip) {
  const txKey = process.env.TENCENT_LBS_KEY;
  const [tx, a, p, i9, qf] = await Promise.all([
  txKey ? getJson(`https://apis.map.qq.com/ws/location/v1/ip?ip=${encodeURIComponent(ip)}&key=${txKey}`) : null,
  getJson(`http://ip-api.com/json/${encodeURIComponent(ip)}?lang=zh-CN&fields=status,country,countryCode,regionName,city,district,isp,org,as,proxy,hosting`),
  getPconline(ip),
  getJson(`https://ip9.com.cn/get?ip=${encodeURIComponent(ip)}`),
  !ip.includes(":") ? getJson(`https://qifu-api.baidubce.com/ip/geo/v1/district?ip=${encodeURIComponent(ip)}`) : null,
]);

  const isProxy = Boolean(a?.proxy || a?.hosting);
  const ad = tx?.status === 0 ? tx.result?.ad_info : null;
  const isCN = ad?.nation === "中国" || a?.countryCode === "CN" || i9?.data?.country_code === "CN" || i9?.data?.country === "中国";


  if (isCN) {
    const prov = ad?.province || p?.pro || i9?.data?.prov || a?.regionName || "";
    const city = ad?.city || p?.city || i9?.data?.city || a?.city || "";
    const dist = ad?.district || qf?.data?.district || p?.region || a?.district || (p?.addr?.match(/([^省市\s]+?(?:区|县|旗))/)?.[1]) || "";

    const ispName = i9?.data?.isp || (p?.addr ? p.addr.split(" ").slice(1).join(" ") : "") || a?.isp || "";
    const parts = [...new Set(["中国", prov, city, dist].filter(Boolean))];
    const reg = parts.join(" / ") + (ispName ? ` · ${ispName}` : "");
    const isp = a?.as ? `${a.as}${ispName ? " · " + ispName : ""}` : ispName || "未知";
     return { region: reg, isp, isProxy, isCN: true, dbg: { tx: tx?.status ?? "null", txMsg: tx?.message || "", qf: qf?.code ?? "null", qfDist: qf?.data?.district || "", pAddr: p?.addr || "" } };

  }

  if (ad) {
    const parts = [...new Set([ad.nation, ad.province, ad.city, ad.district].filter(Boolean))];
    const ispName = a?.isp || "";
    const reg = parts.join(" / ") + (ispName ? ` · ${ispName}` : "");
        return { region: reg, isp: a?.as ? `${a.as}${ispName ? " · " + ispName : ""}` : ispName || "未知", isProxy, isCN: false };
  }

  if (a?.status === "success") {
    const reg = [a.country, a.regionName, a.city, a.district].filter(Boolean).join(" / ") + (a.isp ? ` · ${a.isp}` : "");
    return { region: reg, isp: a.as ? `${a.as}${a.isp ? " · " + a.isp : ""}` : a.isp || "未知", isProxy, isCN: false };
  }

  return { region: "未知", isp: "未知", isProxy, isCN: false };
}

