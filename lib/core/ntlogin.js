"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.CMD_KEY_EXCHANGE = exports.CMD_NEW_DEVICE_LOGIN = exports.CMD_PASSWORD_LOGIN = void 0;
exports.keyExchange = keyExchange;
exports.passwordLogin = passwordLogin;
exports.newDeviceLogin = newDeviceLogin;
exports.getSecInfo = getSecInfo;
exports.toBuf = toBuf;
/**
 * NT 登录（aPad）：ECDH 密钥交换 + SsoNTLoginPasswordLogin
 * 参考 trpc.login.ecdh.EcdhService.SsoKeyExchange / SsoNTLoginPasswordLogin 协议实现
 */
const crypto_1 = require("crypto");
const writer_1 = require("./writer");
const tea = require("./tea");
const pb = require("./protobuf");
const constants_1 = require("./constants");
const CMD_KEY_EXCHANGE = "trpc.login.ecdh.EcdhService.SsoKeyExchange";
exports.CMD_KEY_EXCHANGE = CMD_KEY_EXCHANGE;
const CMD_PASSWORD_LOGIN = "trpc.login.ecdh.EcdhService.SsoNTLoginPasswordLogin";
exports.CMD_PASSWORD_LOGIN = CMD_PASSWORD_LOGIN;
const CMD_NEW_DEVICE_LOGIN = "trpc.login.ecdh.EcdhService.SsoNTLoginPasswordLoginNewDevice";
exports.CMD_NEW_DEVICE_LOGIN = CMD_NEW_DEVICE_LOGIN;
const SERVER_PUBLIC_KEY = Buffer.from([
    0x04,
    0x9D, 0x14, 0x23, 0x33, 0x27, 0x35, 0x98, 0x0E, 0xDA, 0xBE, 0x7E, 0x9E, 0xA4, 0x51, 0xB3, 0x39,
    0x5B, 0x6F, 0x35, 0x25, 0x0D, 0xB8, 0xFC, 0x56, 0xF2, 0x58, 0x89, 0xF6, 0x28, 0xCB, 0xAE, 0x3E,
    0x8E, 0x73, 0x07, 0x79, 0x14, 0x07, 0x1E, 0xEE, 0xBC, 0x10, 0x8F, 0x4E, 0x01, 0x70, 0x05, 0x77,
    0x92, 0xBB, 0x17, 0xAA, 0x30, 0x3A, 0xF6, 0x52, 0x31, 0x3D, 0x17, 0xC1, 0xAC, 0x81, 0x5E, 0x79
]);
const VERIFY_HASH_KEY = Buffer.from([
    0xE2, 0x73, 0x3B, 0xF4, 0x03, 0x14, 0x99, 0x13, 0xCB, 0xF8, 0x0C, 0x7A, 0x95, 0x16, 0x8B, 0xD4,
    0xCA, 0x69, 0x35, 0xEE, 0x53, 0xCD, 0x39, 0x76, 0x4B, 0xEE, 0xBE, 0x2E, 0x00, 0x7E, 0x3A, 0xEE
]);
function enc(obj) {
    return Buffer.from(pb.encode(obj));
}
function toBuf(v) {
    if (!v)
        return constants_1.BUF0;
    if (Buffer.isBuffer(v))
        return v;
    if (typeof v.toBuffer === "function")
        return v.toBuffer();
    return Buffer.from(v);
}
function aesGcmEncrypt(plain, key) {
    const iv = (0, crypto_1.randomBytes)(12);
    const cipher = (0, crypto_1.createCipheriv)(key.length === 16 ? "aes-128-gcm" : "aes-256-gcm", key, iv);
    const enc = Buffer.concat([cipher.update(plain), cipher.final()]);
    return Buffer.concat([iv, enc, cipher.getAuthTag()]);
}
function aesGcmDecrypt(data, key) {
    data = toBuf(data);
    if (data.length <= 28)
        throw new Error("NT 登录响应数据过短");
    const iv = data.subarray(0, 12);
    const tag = data.subarray(data.length - 16);
    const cipher = (0, crypto_1.createDecipheriv)(key.length === 16 ? "aes-128-gcm" : "aes-256-gcm", key, iv);
    cipher.setAuthTag(tag);
    return Buffer.concat([cipher.update(data.subarray(12, data.length - 16)), cipher.final()]);
}
function randomHex(n) {
    return (0, crypto_1.randomBytes)(Math.ceil(n / 2)).toString("hex").slice(0, n);
}
function buildReserveFields(client, secInfo) {
    // 对齐 icalingua buildSSOReserveField：9/11/12/14/19/20/21/28 是 NT 头必需字段
    const qimei = client.device.qImei36 || client.device.qImei16 || "";
    const reserved = {
        9: 1, // flag: wifi
        11: 2052, // locale_id: zh_CN
        12: String(qimei), // qimei
        14: 0, // newconn_flag
        19: 1, // network_type
        20: 1, // ip_stack_type
        21: 0, // message_type
        28: 3, // sso_ip_origin
    };
    if (client.uid)
        reserved[16] = String(client.uid);
    if (Buffer.isBuffer(secInfo) && secInfo.length)
        reserved[24] = secInfo;
    return enc(reserved);
}
async function getSecInfo(client, cmd, seq, data) {
    if (!client.sig.sign_api_addr)
        return constants_1.BUF0;
    if (process.env.ICQQ_NT_DEBUG)
        console.log(`[NT] sign req isBuf=${Buffer.isBuffer(data)} len=${data && data.length}`);
    try {
        const sec = await client.getSign(cmd, seq, data);
        return Buffer.isBuffer(sec) && sec.length ? sec : constants_1.BUF0;
    }
    catch (e) {
        client.emit("internal.verbose", "NT签名异常：" + e.message, 2);
        return constants_1.BUF0;
    }
}
/** 构造 protocol 12 (D2Auth/EncryptEmpty) 包 */
const BUF_UNKNOWN = Buffer.from([0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00]);
function buildNtPacket(client, cmd, payload, seq, secInfo) {
    const apk = client.apk;
    if (!client.sig.nt_session_id)
        client.sig.nt_session_id = (0, crypto_1.randomBytes)(4);
    const sessionId = client.sig.nt_session_id;
    const ksid = Buffer.from("||" + (apk.name || apk.ver));
    const head = new writer_1.default()
        .writeU32(seq)
        .writeU32(apk.subid)
        .writeU32(apk.subid)
        .writeBytes(BUF_UNKNOWN)
        .writeWithLength(client.sig.tgt || constants_1.BUF0)
        .writeWithLength(cmd)
        .writeWithLength(sessionId)
        .writeWithLength(client.device.android_id)
        .writeWithLength(client.sig._ksid || constants_1.BUF0)
        .writeU16(ksid.length + 2)
        .writeBytes(ksid)
        .writeWithLength(buildReserveFields(client, secInfo))
        .read();
    const sso = new writer_1.default().writeWithLength(head).writeWithLength(payload).read();
    const encrypted = tea.encrypt(sso, constants_1.BUF16);
    const frame = new writer_1.default()
        .writeU32(0x0A)
        .writeU8(2)
        .writeWithLength(client.sig.d2 || constants_1.BUF0)
        .writeU8(0)
        .writeWithLength(String(client.uin))
        .writeBytes(encrypted)
        .read();
    return new writer_1.default().writeWithLength(frame).read();
}
async function sendRequest(client, cmd, body) {
    const seq = client.ntNextSeq();
    const secInfo = await getSecInfo(client, cmd, seq, body);
    const pkt = buildNtPacket(client, cmd, body, seq, secInfo);
    if (process.env.ICQQ_NT_DEBUG)
        console.log(`[NT] send ${cmd} seq=${seq} len=${pkt.length}`);
    const payload = await client.ntSend(pkt, seq, 15);
    if (process.env.ICQQ_NT_DEBUG)
        console.log(`[NT] recv ${cmd} seq=${seq} len=${payload.length}`);
    return payload;
}
/** ECDH 密钥交换，获得 session_key / session_ticket */
async function keyExchange(client) {
    const ecdh = (0, crypto_1.createECDH)("prime256v1");
    const publicKey = ecdh.generateKeys();
    const shareKey = ecdh.computeSecret(SERVER_PUBLIC_KEY);
    const timestamp = Date.now();
    // 对齐 icalingua：plain1 第一字段为空串，时间戳用毫秒并按 u64 写入 proof
    const secret = aesGcmEncrypt(enc({ 1: "", 2: client.device.guid }), shareKey);
    const verify = new writer_1.default()
        .writeBytes(publicKey)
        .writeU32(1)
        .writeBytes(secret)
        .writeU64(timestamp)
        .read();
    const verifyHash = aesGcmEncrypt((0, crypto_1.createHash)("sha256").update(verify).digest(), VERIFY_HASH_KEY);
    const body = enc({
        1: publicKey,
        2: 1,
        3: secret,
        4: timestamp,
        5: verifyHash
    });
    const payload = await sendRequest(client, CMD_KEY_EXCHANGE, body);
    const rsp = pb.decode(payload);
    if (!rsp || !rsp[1] || !rsp[3])
        throw new Error("ECDH 密钥交换失败：响应格式不正确");
    const serverPub = toBuf(rsp[3]);
    const shareKey2 = ecdh.computeSecret(serverPub);
    const secretRsp = pb.decode(aesGcmDecrypt(toBuf(rsp[1]), shareKey2));
    const sessionKey = toBuf(secretRsp[1]);
    const sessionTicket = toBuf(secretRsp[2]);
    if (!sessionKey.length || !sessionTicket.length)
        throw new Error("ECDH 密钥交换失败：未取得 session_key/session_ticket");
    return { sessionKey, sessionTicket };
}
/** 根据明文密码生成客户端 A1 */
function generateClientA1(client, password) {
    const md5pass = (0, constants_1.md5)(password);
    const key = (0, constants_1.md5)(Buffer.concat([
        md5pass,
        Buffer.alloc(4),
        (() => { const b = Buffer.allocUnsafe(4); b.writeUInt32BE(Number(client.uin)); return b; })()
    ]));
    const uinStr = Buffer.from(String(client.uin));
    const writer = new writer_1.default()
        .writeU16(4)
        .write32(Math.floor(Math.random() * 0x7fffffff))
        .write32(0)
        .write32(16)
        .write32(0)
        .write32(0)
        .write32(Number(client.uin) >>> 0)
        .write32(Math.floor(Date.now() / 1000))
        .write32(0)
        .writeU8(1)
        .writeBytes(md5pass)
        .writeBytes(client.sig.tgtgt)
        .write32(0)
        .writeU8(1)
        .writeBytes(client.device.guid)
        .write32(1)
        .write32(1)
        .writeU16(uinStr.length)
        .writeBytes(uinStr)
        .writeU16(0);
    return tea.encrypt(writer.read(), key);
}
function buildCommon(client, body) {
    return enc({
        1: {
            1: { 1: String(client.uin) },
            2: {
                1: "ANDROID",
                2: String(client.device.model || client.device.brand || "aPad"),
                3: 2,
                4: client.device.guid
            },
            3: {
                1: "",
                2: 16,
                3: client.apk.id || "com.tencent.mobileqq",
                5: client.apk.qua
            },
            5: client.sig.nt_cookie ? { 1: String(client.sig.nt_cookie) } : {},
            7: { 1: 1 }
        },
        2: body
    });
}
/**
 * 提交 NT 密码登录
 * @param captcha 可选 { sig, randstr, sid } 用于过滑块/验证码
 */
async function passwordLogin(client, password, captcha) {
    const session = client.sig.nt_session;
    if (!session)
        throw new Error("NT 会话不存在，请先进行密钥交换");
    // 验证码回填必须复用同一轮的 A1（T106），官方客户端与参考实现都是如此；
    // 重新生成会导致服务端认为票据与登录凭证不匹配，直接回 140022004
    const a1 = captcha && client.sig.nt_a1 ? client.sig.nt_a1 : generateClientA1(client, password);
    if (!captcha)
        client.sig.nt_a1 = a1;
    const reqBody = {};
    reqBody[1] = a1;
    if (captcha)
        reqBody[2] = { 1: captcha.sig, 2: captcha.randstr, 3: captcha.sid };
    reqBody[5] = { 1: 1 };
    const common = buildCommon(client, enc(reqBody));
    const androidCommon = enc({
        2: common,
        3: { 1: 0, 2: String(client.uin) }
    });
    const secBuffer = aesGcmEncrypt(androidCommon, session.sessionKey);
    const forward = enc({
        1: session.sessionTicket,
        4: 1,
        5: secBuffer
    });
    const payload = await sendRequest(client, CMD_PASSWORD_LOGIN, forward);
    return decodeLoginPayload(client, payload);
}
/** 解析 NT 登录类响应 */
function decodeLoginPayload(client, payload) {
    const fwd = pb.decode(payload);
    const raw = aesGcmDecrypt(toBuf(fwd[5]), client.sig.nt_session.sessionKey);
    const wrapper = pb.decode(raw);
    const inner = wrapper[2];
    if (!inner)
        throw new Error("NT 登录响应缺少 common 字段");
    const head = inner[1] || {};
    // 服务端下发的登录 Cookie 必须在后续（验证码/设备验证）请求中原样带回，否则报 140022012 INVALID_COOKIE
    if (head[5] && head[5][1] !== undefined)
        client.sig.nt_cookie = String(head[5][1]);
    const bodyBuf = toBuf(inner[2]);
    const errorInfo = head[4];
    const retcode = errorInfo && errorInfo[1] !== undefined ? Number(errorInfo[1]) : 0;
    const resp = bodyBuf.length ? pb.decode(bodyBuf) : {};
    return {
        retcode,
        errorInfo,
        cookie: head[5] && head[5][1] ? String(head[5][1]) : "",
        tickets: resp[1],
        secCheck: resp[2],
        secProtect: resp[3],
        account: resp[4],
        loginProcessRsp: resp[5]
    };
}
/** 提交新设备验证通过后的凭证，换取登录票据 */
async function newDeviceLogin(client, sig) {
    const session = client.sig.nt_session;
    if (!session)
        throw new Error("NT 会话不存在，请先进行密钥交换");
    const common = buildCommon(client, enc({ 1: sig }));
    const androidCommon = enc({
        2: common,
        3: { 1: 0, 2: String(client.uin) }
    });
    const secBuffer = aesGcmEncrypt(androidCommon, session.sessionKey);
    const forward = enc({
        1: session.sessionTicket,
        4: 1,
        5: secBuffer
    });
    const payload = await sendRequest(client, CMD_NEW_DEVICE_LOGIN, forward);
    return decodeLoginPayload(client, payload);
}
