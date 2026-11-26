"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.startRKeyTimer = exports.refreshRKey = exports.applyRKey = exports.getRKey = exports.setRKey = void 0;
const pb = require("./protobuf");
let cache = null;
function setRKey(v) {
    cache = v;
}
exports.setRKey = setRKey;
function getRKey() {
    return cache;
}
exports.getRKey = getRKey;
function applyRKey(url, group) {
    if (!cache || !url)
        return url;
    if (!cache.expire || Date.now() / 1000 > cache.expire)
        return url;
    const key = group ? cache.group : cache.private;
    if (!key || !/[?&]rkey=/.test(url))
        return url;
    return url.replace(/([?&])rkey=[^&]*/, `$1rkey=${key}`);
}
exports.applyRKey = applyRKey;
function toStr(v) {
    return typeof v === "string" && v.length > 8 ? v : "";
}
async function refreshRKey(client) {
    try {
        const payload = pb.decode(await client.sendUni("trpc.qq_down_file.DownloadFile.GetRKey", pb.encode({ 1: 3 })));
        if (process.env.ICQQ_NT_DEBUG)
            client.logger.debug(`GetRKey => ${JSON.stringify(payload)}`);
        const d = payload && payload[2];
        if (!d)
            return;
        const group = toStr(d[1]);
        const priv = toStr(d[3]) || (typeof d[2] === "string" ? toStr(d[2]) : "");
        let expire = Number(d[4]) || 0;
        if (!expire)
            expire = Math.floor(Date.now() / 1000) + 600;
        else if (expire < 1e9)
            expire = Math.floor(Date.now() / 1000) + expire;
        if (group || priv)
            setRKey({ group, private: priv, expire });
    }
    catch (err) {
        if (process.env.ICQQ_NT_DEBUG)
            client.logger.debug(`GetRKey 失败: ${err.message}`);
    }
}
exports.refreshRKey = refreshRKey;
let timer = null;
function startRKeyTimer(client) {
    if (timer)
        clearInterval(timer);
    refreshRKey(client);
    timer = setInterval(() => refreshRKey(client), 600000);
    if (timer.unref)
        timer.unref();
}
exports.startRKeyTimer = startRKeyTimer;
