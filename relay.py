#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
应用管家 AI v2 - 云端中继服务器（单文件，Python 标准库，零依赖）

架构（v2）:
- 车机是薄执行端 + 二维码登录门：整个软件被登录锁住，手机扫码确认登录后
  车机才解锁。AI 在车机端运行，车机拿手机下发的配置分析自身、执行指令。
- 手机端只做：扫码确认登录、填写 AI 配置（API 地址/key/模型）经 E2E 通道
  下发车机、语音/文字下指令、看结果、确认命令、退出登录。
- 数据流：手机填配置下发 -> 车机拿配置分析自身/执行 -> 结果回手机 ->
  手机继续控制（下指令/确认命令），形成闭环。所有判断在车机 AI 与用户，
  中继只转发密文信封，不做决策、不碰 AI 请求（无 /api/ai 转发）。

用法:  python3 relay.py [端口]        默认 8765
车机连接:  ws://你的服务器:8765/car   （或经反代 wss://域名/car）
手机扫码打开车机二维码里的地址即可，无需装 App。

协议:
- 车机 WS 连 /car，发 {"type":"hello","device":"品牌 型号",
  "resumeSid":"...","resumeToken":"..."}（resume 可空）。
  中继回 {"type":"session","sid":...,"token":...,"resumeToken":...,
  "loggedIn":bool,"expires":epoch秒,"resumed":bool}。
  resume 有效（sid+resumeToken 匹配且会话未过期）则复用会话、保留登录态；
  配对 token 未被消费则原样返回（重连后二维码不变），已消费才置空；
  否则新建会话 + 一次性 token。
  登录已过期但会话尚在时 resume 仍复用会话，登录态被清除
  （loggedIn=false、token 置空），车机需发 new_token 出新码重新扫码。
- 车机发 {"type":"new_token"} 请求新配对码（本地重置时），中继回
  {"type":"token","token":...} 并清除 phoneToken/登录态。
- 车机发 {"type":"car","payload":"enc:.../plain:..."} 转手机队列。
- 车机发 {"type":"logout"} 清登录态，手机经 poll 的 loggedIn=false 得知
  （phoneToken 保留，手机可重新确认登录；要强制重新扫码请发 new_token）。
  ai3 起车机本地退出/重置配对/登录过期都发 new_token 注销旧手机
  （清 phoneToken+登录态，手机下一次 poll 即显示会话失效需重新扫码）；
  离线时车机把注销挂起，重连 resume 旧会话后立即执行，不再留孤儿会话。
- 手机扫码打开 /?sid=&t=#k=密钥。POST /api/join {sid,token} 一次性换
  phoneToken，返回 {ok,phoneToken,device,loggedIn,expires}；刷新用
  sessionStorage 存 phoneToken 恢复（GET /api/poll 返回
  loggedIn/device/expires/carOnline/msgs）。
- POST /api/login {sid,phoneToken} 确认登录：loggedIn=true，
  expires=now+12h，通知车机 {"type":"login","expires":...}。
- POST /api/logout {sid,phoneToken}：清登录+phoneToken，通知车机
  {"type":"logout"}。之后必须重新扫码（车机出新码）。
- POST /api/send {sid,phoneToken,payload} 仅 loggedIn 时转发车机
  {"type":"phone","payload":...}，未登录拒绝。
- 会话清理：pending（未登录）超 30 分钟无活动清；已登录按 expires 过期
  清登录态（清 phoneToken 并通知车机 logout，会话保留待车机出新码重新扫码，
  之后按 pending 计时清理）。车机心跳 ping 算活动（在线等扫码不会被清）；
  车机连接超过 RELAY_CAR_IDLE_TIMEOUT 秒（默认 120，车机 25 秒一 ping）
  无任何帧视为半开死连接并断开，carOnline 随之变假，车机重连 resume 恢复。
  同一会话只认最新一条车机连接：resume 时旧连接被关闭，旧连接发来的
  new_token/logout/car 消息一律忽略（防重连竞态/僵尸连接踢掉手机）。
- 车机地址填漏 /car 也能连：带 WebSocket Upgrade 的请求不分路径都按车机
  连接处理（/、/car、/car/ 均可）；普通浏览器打开 / 仍是手机页。

安全说明:
- 配对 token 一次性，手机加入后即失效；二维码即钥匙，不要外发。
- 手机与车机之间默认端到端 AES-GCM 加密（密钥只在二维码 #fragment 里，
  不会发给本服务器），本服务器只能看到密文。AI 配置（含 key）经此 E2E
  通道下发并保存在车机本机。明文模式两端一致拒绝（ai3）：手机浏览器
  不支持 WebCrypto（非 HTTPS 环境）时页面禁止登录/下发并提示改用
  HTTPS；车机拒绝执行 plain: 指令、绝不明文回传；中继也拒收非 enc:
  的 payload。部署必须走 HTTPS/WSS，明文 HTTP 下闭环不成立。
- 仍建议自建中继、并用 HTTPS/WSS 反代（语音识别也需要安全上下文）。
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote
import urllib.request

PENDING_TTL = int(os.environ.get("RELAY_PENDING_TTL", "1800"))   # pending 30 分钟无活动清理
LOGIN_TTL = int(os.environ.get("RELAY_LOGIN_TTL", str(12 * 3600)))  # 登录有效期 12 小时
CAR_IDLE_TIMEOUT = int(os.environ.get("RELAY_CAR_IDLE_TIMEOUT", "120"))  # 车机无帧超时（心跳 25s）
MAX_WS_MSG = 8 * 1024 * 1024      # 单条车机消息上限（含分片累计）
MAX_HTTP_BODY = 1024 * 1024       # 手机 POST 上限（配置/指令远小于此）
MAX_QUEUE_BYTES = 4 * 1024 * 1024  # 每会话待手机取走的消息总长上限
sessions = {}
lock = threading.Lock()


def _eq(a, b):
    """常数时间比较 token（任一非字符串/为空即不相等）。"""
    return isinstance(a, str) and isinstance(b, str) and bool(a) and bool(b) \
        and hmac.compare_digest(a, b)


def now():
    return time.time()


def _expire_locked(s):
    """登录过期则清登录态+phoneToken（会话保留待出新码）。调用方持锁。

    返回需要通知 logout 的车机连接（无则 None）；只在 loggedIn 由真变假
    的那一次返回，避免重复通知。
    """
    if s.get("loggedIn") and s.get("expires") and now() >= s["expires"]:
        s["loggedIn"] = False
        s["expires"] = 0
        s["phoneToken"] = None
        s["last"] = now()  # 之后按 pending 计时，给重新扫码留窗口
        return s.get("car")
    return None


def _notify_logout(car):
    if car:
        try:
            car.send_text(json.dumps({"type": "logout"}))
        except Exception:
            pass


def cleanup_once():
    """一轮会话清理（cleanup 线程每分钟调用，也便于测试直接调用）。"""
    to_close = []
    to_notify = []
    with lock:
        for sid in list(sessions.keys()):
            s = sessions[sid]
            car = _expire_locked(s)
            if car:
                to_notify.append(car)
                continue
            if not s.get("loggedIn") and now() - s["last"] > PENDING_TTL:
                sessions.pop(sid, None)
                if s.get("car"):
                    to_close.append(s["car"])
    for car in to_notify:
        _notify_logout(car)
    for car in to_close:
        try:
            car.close()
        except Exception:
            pass


def cleanup():
    while True:
        time.sleep(60)
        try:
            cleanup_once()
        except Exception:
            pass


class WSConn:
    """Minimal server-side WebSocket connection."""

    def __init__(self, sock):
        self.sock = sock
        self.wlock = threading.Lock()
        self.alive = True

    def send_text(self, text):
        data = text.encode("utf-8")
        header = bytearray([0x81])
        n = len(data)
        if n < 126:
            header.append(n)
        elif n < 65536:
            header.append(126)
            header += struct.pack(">H", n)
        else:
            header.append(127)
            header += struct.pack(">Q", n)
        with self.wlock:
            self.sock.sendall(bytes(header) + data)

    def recv(self):
        """Returns (opcode, payload bytes, fin) or (None, None, True)."""
        buf = self._read(2)
        if not buf:
            return None, None, True
        b0, b1 = buf[0], buf[1]
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = b1 & 0x80
        length = b1 & 0x7F
        if length == 126:
            length = struct.unpack(">H", self._read(2))[0]
        elif length == 127:
            length = struct.unpack(">Q", self._read(8))[0]
        if length > MAX_WS_MSG:
            return None, None, True
        mask = self._read(4) if masked else None
        payload = self._read(length) if length else b""
        if mask:
            payload = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
        return opcode, payload, fin

    def _read(self, n):
        data = b""
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                raise ConnectionError("closed")
            data += chunk
        return data

    def close(self):
        self.alive = False
        # 必须先 shutdown：只 close() 唤不醒另一线程里阻塞的 recv，
        # 连接会变僵尸（清理/踢旧连接都关不掉，对端还以为在线）。
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>应用管家 AI 遥控</title>
<style>
body{font-family:sans-serif;margin:12px;background:#111;color:#eee}
input,textarea,button{width:100%;box-sizing:border-box;margin:6px 0;padding:12px;font-size:16px;border-radius:8px;border:1px solid #444;background:#222;color:#eee}
button{background:#1565c0;border:none;color:#fff}
button.warn{background:#b71c1c}
button:disabled{background:#444;color:#999}
#log{white-space:pre-wrap;background:#000;padding:10px;border-radius:8px;min-height:180px;max-height:45vh;overflow:auto;font-size:14px}
.cmd{background:#263238;padding:10px;border-radius:8px;margin:6px 0}
.small{font-size:13px;color:#aaa}
.red{color:#ff8a80}
#encbar{padding:8px;border-radius:8px;background:#1b5e20;margin:6px 0}
#encbar.plain{background:#b71c1c}
#statusbar{padding:8px;border-radius:8px;background:#263238;margin:6px 0;font-size:14px}
#gate{padding:16px 12px;border-radius:8px;background:#1a1a2e;margin:12px 0;text-align:center}
#gate .dev{font-size:20px;margin:10px 0}
#control{display:none}
.safety{padding:8px;border-radius:8px;background:#4e342e;font-size:13px;margin:6px 0}
</style></head><body>
<h2>应用管家 AI 遥控</h2>
<div class="safety">🚗 行车安全：请停车后再操作手机，切勿行车中扫码/下指令。🔑 二维码即钥匙：扫码确认登录即解锁车机软件，不要把二维码发给陌生人。</div>
<div id="encbar">正在连接…</div>
<div id="statusbar">状态确认中…</div>

<div id="gate">
  <div>车机设备</div>
  <div class="dev" id="gateDevice">（确认中…）</div>
  <p class="small" id="gateHint">确认登录后车机软件解锁，本手机即可下发 AI 配置和指令。登录有效期 12 小时。</p>
  <button id="loginBtn" onclick="doLogin()" disabled>确认登录</button>
</div>

<div id="control">
<p class="small">数据流：手机填 AI 配置下发车机 → 车机用配置分析自身/执行指令 → 结果回传手机 → 手机继续控制（下指令、确认命令）。AI 在车机端运行，手机不直连 AI。</p>
<h3>1. AI 配置（下发到车机保存）</h3>
<input id="apiurl" placeholder="API 地址，如 https://api.example.com/v1">
<input id="apikey" placeholder="API Key" type="password">
<input id="model" placeholder="模型名">
<button onclick="sendConfig()">下发配置到车机</button>
<p class="small">表单只存在本手机浏览器（localStorage）方便重填；点「下发」后配置（含 Key）经端到端加密通道发到车机并保存在车机本机，中继服务器看不到明文；无法加密时（非 HTTPS）页面禁止登录/下发，见上方红条。</p>
<h3>2. 语音 / 文字下指令</h3>
<button id="voiceBtn" onclick="voice()">🎤 语音输入</button>
<p class="small" id="voiceHint"></p>
<textarea id="ask" rows="2" placeholder="或在这里打字，如：ADB 打不开怎么办"></textarea>
<button onclick="sendAsk()">发送到车机</button>
<button onclick="sendSimple('check')">一键 ADB 诊断（开发者/USB调试/无线调试/端口）</button>
<button onclick="sendSimple('analyze')">AI 分析：怎么开启这台车机的 ADB</button>
<button onclick="searchGuide()">联网查这台车机开启 ADB / 工厂模式的方法</button>
<button onclick="sendSimple('open_dev')">打开车机开发者选项页</button>
<button onclick="sendSimple('enable_adb')">尝试开启 USB 调试</button>
<button onclick="sendSimple('enable_wifi_adb')">尝试开启无线 ADB（5555）</button>
<button onclick="sendSimple('engineer_scan')">扫描工程模式/工厂诊断入口</button>
<button onclick="sendSimple('open_about')">打开关于本机（连点版本号开开发者）</button>
<button onclick="sendSimple('open_wifi_pair')">打开无线调试配对页</button>
<button onclick="sendSimple('net_check')">网络/时间检查</button>
<button onclick="sendSimple('app_list')">查看第三方应用列表</button>
<button onclick="sendSimple('storage_scan')">存储占用扫描</button>
<button onclick="sendSimple('screenshot')">📷 远程截屏查看车机画面</button>
<button onclick="sendSimple('getlog')">⬇ 拉取车机日志/ADB 诊断报告到手机</button>
<img id="shot" style="width:100%;border-radius:8px;display:none">
<h3>车机状态与结果</h3>
<div id="cmds"></div>
<div id="log"></div>
<button class="warn" onclick="doLogout()">退出登录（车机重新锁定，需重新扫码）</button>
</div>
<script>
var q=new URLSearchParams(location.search);
var sid=q.get('sid')||'', token=q.get('t')||'';
var keyB64=(location.hash||'').replace('#k=','');
var phoneToken='', cryptoKey=null, encMode=false;
var loggedIn=false, device='', expires=0, carOnline=false, dead=false, joinTried=false;
function b64urlToBytes(s){s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';var b=atob(s),a=new Uint8Array(b.length);for(var i=0;i<b.length;i++)a[i]=b.charCodeAt(i);return a;}
function bytesToB64url(a){var s='';for(var i=0;i<a.length;i++)s+=String.fromCharCode(a[i]);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function log(t){var el=document.getElementById('log');el.textContent+=t+'\n';el.scrollTop=el.scrollHeight;}
function fmtExp(e){return e?new Date(e*1000).toLocaleString():'—';}
function render(){
  document.getElementById('gateDevice').textContent=device||'（未知设备）';
  document.getElementById('gate').style.display=loggedIn?'none':'block';
  document.getElementById('control').style.display=loggedIn?'block':'none';
  document.getElementById('loginBtn').disabled=!phoneToken||dead||!encMode;
  var st=document.getElementById('statusbar');
  if(dead){st.textContent='⚠️ 会话已失效，请在车机重新生成二维码扫码';}
  else if(loggedIn){st.textContent='✅ 已登录 '+(device||'车机')+'，到期 '+fmtExp(expires)+'，车机'+(carOnline?'在线':'离线（重连后自动恢复）');}
  else{st.textContent='🔒 未登录，车机软件锁定中'+(device?'（'+device+'）':'')+'，车机'+(carOnline?'在线':'离线');}
}
async function initCrypto(){
  if(keyB64 && window.crypto && crypto.subtle){
    try{
      cryptoKey=await crypto.subtle.importKey('raw',b64urlToBytes(keyB64),{name:'AES-GCM'},false,['encrypt','decrypt']);
      encMode=true;
    }catch(e){ encMode=false; }
  }
  var bar=document.getElementById('encbar');
  if(encMode){bar.textContent='🔒 端到端加密已开启，中继看不到内容（含下发的 API Key）';}
  else{bar.className='plain';bar.textContent='⛔ 当前浏览器无法端到端加密（需用 HTTPS 打开本页，且二维码须带完整 #k= 密钥）：明文模式已两端一致禁用，禁止登录和下发（避免 API Key 明文经中继、指令被伪造）。请把中继部署在 HTTPS 后，车机填 wss://域名/car，重新扫码。';}
  render();
}
async function pack(obj){
  var s=JSON.stringify(obj);
  if(!encMode) throw '明文模式已禁用：请用 HTTPS 打开本页';
  var iv=crypto.getRandomValues(new Uint8Array(12));
  var ct=await crypto.subtle.encrypt({name:'AES-GCM',iv:iv},cryptoKey,new TextEncoder().encode(s));
  var out=new Uint8Array(12+ct.byteLength);out.set(iv);out.set(new Uint8Array(ct),12);
  return 'enc:'+bytesToB64url(out);
}
async function unpack(payload){
  if(payload.indexOf('plain:')===0) throw '收到明文消息已拒绝（防中继/中间人伪造）：请确认中继为 HTTPS/WSS 部署并重新扫码';
  if(payload.indexOf('enc:')===0){
    if(!encMode) throw '收到加密消息但本浏览器不支持解密';
    var raw=b64urlToBytes(payload.substring(4));
    var pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:raw.slice(0,12)},cryptoKey,raw.slice(12));
    return JSON.parse(new TextDecoder().decode(pt));
  }
  throw '未知消息格式';
}
async function post(path,body){
  var r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  return await r.json();
}
async function sendObj(obj){
  if(!encMode){alert('明文模式已禁用：当前页面无法加密（需 HTTPS 打开），禁止下发以免 API Key 明文经中继。请用 HTTPS 地址重新扫码。');return false;}
  if(!loggedIn){alert('未登录，请先确认登录');return false;}
  var payload=await pack(obj);
  var r;
  try{ r=await post('/api/send',{sid:sid,phoneToken:phoneToken,payload:payload}); }
  catch(e){ log('发送失败：网络错误，指令可能未送达车机，请确认车机状态后重试');return false; }
  if(!r.ok) log('发送失败：'+(r.err||''));
  return r.ok;
}
function saveState(m){
  // poll 取走即删，刷新页面后靠 sessionStorage 恢复日志/待确认命令
  try{ sessionStorage.setItem('state:'+sid,JSON.stringify({log:m.log||'',cmds:m.cmds||[]})); }catch(e){}
}
function restoreState(){
  try{
    var s=JSON.parse(sessionStorage.getItem('state:'+sid)||'null');
    if(s){document.getElementById('log').textContent=s.log||'';renderCmds(s.cmds);}
  }catch(e){}
}
function clearState(){ try{ sessionStorage.removeItem('state:'+sid); }catch(e){} }
function saveCfg(){
  try{
    localStorage.setItem('cfg_url',document.getElementById('apiurl').value);
    localStorage.setItem('cfg_key',document.getElementById('apikey').value);
    localStorage.setItem('cfg_model',document.getElementById('model').value);
  }catch(e){}
}
function loadCfg(){
  try{
    document.getElementById('apiurl').value=localStorage.getItem('cfg_url')||'';
    document.getElementById('apikey').value=localStorage.getItem('cfg_key')||'';
    document.getElementById('model').value=localStorage.getItem('cfg_model')||'';
  }catch(e){}
  ['apiurl','apikey','model'].forEach(function(id){
    document.getElementById(id).addEventListener('input',saveCfg);
  });
}
function sendConfig(){
  saveCfg();
  sendObj({type:'config',url:document.getElementById('apiurl').value.trim(),
    key:document.getElementById('apikey').value.trim(),
    model:document.getElementById('model').value.trim()})
    .then(function(ok){if(ok)log('配置已下发到车机保存');});
}
function sendAsk(){
  var t=document.getElementById('ask').value.trim();
  if(!t)return;
  log('我：'+t);
  sendObj({type:'ask',text:t});
  document.getElementById('ask').value='';
}
async function searchGuide(){
  log('正在联网搜索这台车机的 ADB/工厂模式资料…');
  try{
    var r=await post('/api/search',{sid:sid,phoneToken:phoneToken,q:'车机 开启ADB 开发者选项 USB调试 工厂模式 密码'});
    if(!r.ok){log('搜索失败：'+(r.err||''));return;}
    var txt='联网搜索：'+r.query+'\n';
    (r.results||[]).forEach(function(x,i){txt+=(i+1)+'. '+x.title+'\n'+x.snippet+'\n'+x.url+'\n';});
    if(!(r.results||[]).length) txt+='没搜到结果，换个关键词或检查中继网络。';
    log(txt);
    await sendObj({type:'ask',text:'下面是联网搜到的这台车机开启 ADB/工厂模式的资料，请结合 ADB 诊断报告，判断哪些适用于这台机器，给车主最短可执行步骤，不确定的标注不确定：\n'+txt});
  }catch(e){log('搜索异常：'+e);}
}
function sendSimple(type){ sendObj({type:type}).then(function(ok){if(ok)log('已发送指令：'+type);}); }
function voice(){
  var SR=window.SpeechRecognition||window.webkitSpeechRecognition;
  if(!SR){alert('当前浏览器不支持语音识别（需 Chrome + HTTPS），请改用文字输入');return;}
  var rec=new SR();rec.lang='zh-CN';rec.interimResults=false;
  document.getElementById('voiceBtn').textContent='🎤 正在听…请说话';
  rec.onresult=function(e){
    var t=e.results[0][0].transcript;
    document.getElementById('ask').value=t;
    log('语音识别：'+t);
    sendAsk();
  };
  rec.onerror=function(e){log('语音识别出错：'+e.error+'（可改用文字输入）');};
  rec.onend=function(){document.getElementById('voiceBtn').textContent='🎤 语音输入';};
  rec.start();
}
function renderCmds(cmds){
  var box=document.getElementById('cmds');box.innerHTML='';
  (cmds||[]).forEach(function(c){
    var d=document.createElement('div');d.className='cmd';
    var label=c.risk==='write'?'⚠️ 写操作':(c.risk==='blocked'?'⛔ 已拦截':'只读');
    d.innerHTML='<div>'+label+' 命令：<code></code></div>';
    d.querySelector('code').textContent=c.cmd;
    if(c.risk!=='blocked'){
      var b=document.createElement('button');
      b.textContent=c.risk==='write'?'确认在车机执行（写操作）':'在车机执行';
      if(c.risk==='write')b.className='warn';
      b.onclick=function(){
        if(c.risk==='write'&&!confirm('这是写操作，将在车机上执行：\n'+c.cmd+'\n确定？'))return;
        sendObj({type:'exec',id:c.id});
        b.disabled=true;b.textContent='已确认，车机执行中…';
      };
      d.appendChild(b);
    }
    box.appendChild(d);
  });
}
async function doLogin(){
  if(!encMode){alert('明文模式已禁用：当前页面无法加密（需 HTTPS 打开），禁止登录。请把中继部署在 HTTPS 后重新扫码。');return;}
  var r;
  try{ r=await post('/api/login',{sid:sid,phoneToken:phoneToken}); }
  catch(e){alert('登录请求网络错误：若中继已收到，页面会自动进入控制区；否则请重试');return;}
  if(!r.ok){alert('登录失败：'+(r.err||'请重新扫码'));return;}
  loggedIn=true;expires=r.expires||expires;device=r.device||device;
  render();log('已确认登录，车机解锁，到期 '+fmtExp(expires));
}
async function doLogout(){
  if(!confirm('退出登录？车机将重新锁定，之后需重新扫码登录。'))return;
  try{ await post('/api/logout',{sid:sid,phoneToken:phoneToken}); }
  catch(e){alert('退出请求网络错误：若中继已收到，页面会自动回到登录门；否则请重试');return;}
  try{ sessionStorage.removeItem('pt:'+sid); }catch(e){}
  clearState();
  phoneToken='';loggedIn=false;expires=0;dead=true;
  document.getElementById('gateHint').textContent='已退出登录。请在车机重新生成二维码扫码登录。';
  render();
}
// 返回 'ok' / 'invalid'（码已失效，别再试）/ 'neterr'（网络错误，可重试；
// 中继重启的几秒里扫码不该把页面打死）
async function tryJoin(){
  joinTried=true;
  var r;
  try{ r=await post('/api/join',{sid:sid,token:token}); }
  catch(e){ joinTried=false; return 'neterr'; }
  if(!r.ok)return 'invalid';
  phoneToken=r.phoneToken;device=r.device||device;
  loggedIn=!!r.loggedIn;expires=r.expires||0;
  try{ sessionStorage.setItem('pt:'+sid,phoneToken); }catch(e){}
  render();
  return 'ok';
}
async function poll(){
  if(dead)return;
  try{
    if(!phoneToken && token && !joinTried){
      // 上一轮重新配对遇到网络错误：这轮再试（码失效才判死）
      var jr=await tryJoin();
      if(jr==='invalid'){
        dead=true;clearState();
        document.getElementById('gateHint').textContent='会话已过期或已退出，请在车机重新生成二维码扫码。';
        render();return;
      }
    }
    if(phoneToken){
      var r=await (await fetch('/api/poll?sid='+encodeURIComponent(sid)+'&phoneToken='+encodeURIComponent(phoneToken))).json();
      if(!r.ok){
        // phoneToken 失效（过期/退出/车机重置）：清掉，尝试用二维码 token 重新加入一次
        try{ sessionStorage.removeItem('pt:'+sid); }catch(e){}
        phoneToken='';loggedIn=false;expires=0;
        var jr2=(!joinTried && token)?await tryJoin():'invalid';
        if(jr2==='ok'||jr2==='neterr'){
          // 已重新配对，或网络错误待下一轮重试，继续轮询
          render();
        }else{
          dead=true;clearState();
          document.getElementById('gateHint').textContent='会话已过期或已退出，请在车机重新生成二维码扫码。';
          render();return;
        }
      }else{
        var was=loggedIn;
        loggedIn=!!r.loggedIn;device=r.device||device;expires=r.expires||0;carOnline=!!r.carOnline;
        if(was&&!loggedIn)log('登录已失效（车机退出或到期），车机重新锁定');
        render();
        for(var i=0;i<r.msgs.length;i++){
          try{
            var m=await unpack(r.msgs[i]);
            if(m.type==='state'){document.getElementById('log').textContent=m.log||'';renderCmds(m.cmds);saveState(m);}
            else if(m.type==='toast'){log(m.text);}
            else if(m.type==='shot'){var im=document.getElementById('shot');im.src=m.data;im.style.display='block';log('收到车机截屏');}
            else if(m.type==='file'){var blob=new Blob([m.content],{type:'text/plain'});var a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=m.name||'car-log.txt';a.click();log('已下载：'+a.download);}
            else if(m.text){log(m.text);}
            else if(m.report){log(m.report);}
          }catch(e){log('消息处理失败：'+e);}
        }
      }
    }
  }catch(e){}
  setTimeout(poll,1500);
}
(async function(){
  loadCfg();
  if(!(window.SpeechRecognition||window.webkitSpeechRecognition)){
    document.getElementById('voiceHint').textContent='当前浏览器不支持语音识别（需 Chrome + HTTPS 打开本页），请用文字输入。';
  }
  await initCrypto();
  if(!sid){dead=true;document.getElementById('gateHint').textContent='链接缺少会话参数，请扫描车机二维码打开。';render();return;}
  // 配对 token 一次性：phoneToken 存 sessionStorage，刷新页面不用重新扫码，
  // 已登录状态由 poll 恢复直接进控制区。
  try{ phoneToken=sessionStorage.getItem('pt:'+sid)||''; }catch(e){}
  restoreState(); // 刷新后恢复日志/待确认命令（控制区登录后才显示）
  if(phoneToken){
    render(); // 先显示登录门，poll 拿到 loggedIn 后自动切到控制区
  }else{
    var jr;
    do{
      jr=await tryJoin();
      if(jr==='neterr'){
        document.getElementById('gateHint').textContent='连接中继失败，正在重试…（中继重启中请稍候）';
        render();
        await new Promise(function(res){setTimeout(res,3000);});
      }
    }while(jr==='neterr');
    if(jr!=='ok'){
      dead=true;clearState();
      document.getElementById('gateHint').textContent='配对失败：二维码已失效，请在车机重新生成二维码扫码。';
      render();return;
    }
  }
  poll();
})();
</script></body></html>
"""


def web_search(query):
    """Best-effort web search for model-specific ADB/factory guides.
    Tries Bing then DuckDuckGo HTML; returns [{title,snippet,url}]."""
    out = []
    headers = {"User-Agent": "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/120 Safari/537.36"}
    for url in ("https://www.bing.com/search?q=" + quote(query),
                "https://html.duckduckgo.com/html/?q=" + quote(query)):
        try:
            req = urllib.request.Request(url, headers=headers)
            html = urllib.request.urlopen(req, timeout=12).read().decode("utf-8", "ignore")
        except Exception:
            continue
        # Bing: <li class="b_algo">...<h2><a href="URL">TITLE</a>...<p>SNIP</p>
        for m in re.finditer(r'<h2[^>]*><a[^>]+href="(https?://[^"]+)"[^>]*>(.*?)</a>', html, re.S):
            title = re.sub(r"<[^>]+>", "", m.group(2)).strip()
            tail = html[m.end():m.end()+1200]
            pm = re.search(r"<p[^>]*>(.*?)</p>", tail, re.S)
            snip = re.sub(r"<[^>]+>", "", pm.group(1)).strip() if pm else ""
            if title:
                out.append({"title": title[:160], "snippet": snip[:400], "url": m.group(1)[:300]})
            if len(out) >= 8:
                break
        if out:
            break
        # DDG: result__a / result__snippet
        for m in re.finditer(r'class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', html, re.S):
            title = re.sub(r"<[^>]+>", "", m.group(2)).strip()
            tail = html[m.end():m.end()+1200]
            pm = re.search(r'class="result__snippet"[^>]*>(.*?)</a>', tail, re.S)
            snip = re.sub(r"<[^>]+>", "", pm.group(1)).strip() if pm else ""
            if title:
                out.append({"title": title[:160], "snippet": snip[:400], "url": m.group(1)[:300]})
            if len(out) >= 8:
                break
        if out:
            break
    return out


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60  # HTTP 慢连接超时；车机 WS 升级后改用 CAR_IDLE_TIMEOUT

    def log_message(self, fmt, *args):
        msg = fmt % args
        # poll 每 1.5 秒一条、health 同理：不记，免得日志被刷爆；
        # 其余请求行里的 token 参数必须脱敏（二维码 t / phoneToken
        # 曾明文进 relay.log，拿到日志即可冒充手机控制车机）。
        if re.search(r'"(?:GET|POST) /(?:api/poll|health)(?:[? ])', msg):
            return
        msg = re.sub(r"([?&](?:phoneToken|resumeToken|token|t)=)[^&\s\"]+",
                     r"\1***", msg)
        sys.stderr.write("[relay] " + msg + "\n")

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
        data = body.encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True

    def _json_body(self):
        """返回 dict；格式错误/过大返回 None 并置 self._body_err。

        未读完请求体时置 close_connection，避免残余字节污染
        keep-alive 的下一条请求（曾把大请求体当请求行解析）。
        """
        self._body_err = "请求格式错误"
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            self.close_connection = True
            return None
        if n < 0:
            self.close_connection = True
            return None
        if n > MAX_HTTP_BODY:
            self._body_err = "请求过大（上限 1MB）"
            self.close_connection = True
            return None
        if n == 0:
            return {}
        try:
            body = json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return None
        if not isinstance(body, dict):
            return None
        return body

    @staticmethod
    def _str(body, key):
        v = body.get(key, "")
        return v if isinstance(v, str) else ""

    def _auth_locked(self, sid, pt):
        """持锁调用。返回 (session, expired_car)：phoneToken 不匹配 session 为 None；
        登录刚过期时 session 为 None 且 expired_car 需在锁外通知 logout。"""
        s = sessions.get(sid)
        if not s or not _eq(s.get("phoneToken"), pt):
            return None, None
        car = _expire_locked(s)
        if car is not None or (not s.get("loggedIn") and s.get("phoneToken") is None):
            # 过期已清 phoneToken（car 可能离线为 None）：本次鉴权按过期处理
            return None, car
        return s, None

    def do_GET(self):
        u = urlparse(self.path)
        # 车机地址填漏 /car（http://host:8765、https://域名）时 WS 路径是 /：
        # 带 Upgrade 的请求不分路径都按车机连接处理，浏览器打开 / 不受影响。
        if "websocket" in (self.headers.get("Upgrade") or "").lower() \
                or u.path in ("/car", "/car/"):
            self.handle_car_ws()
        elif u.path == "/" or u.path == "/index.html":
            self._send(200, PAGE, "text/html; charset=utf-8")
        elif u.path == "/api/poll":
            q = parse_qs(u.query)
            sid = (q.get("sid") or [""])[0]
            pt = (q.get("phoneToken") or [""])[0]
            with lock:
                s, expired_car = self._auth_locked(sid, pt)
                if not s:
                    resp = {"ok": False, "err": "登录已过期，请重新扫码" if expired_car is not None
                            else "会话无效或已过期"}
                    msgs = None
                else:
                    msgs = s["to_phone"]
                    s["to_phone"] = []
                    s["last"] = now()
                    resp = {"ok": True, "msgs": msgs,
                            "loggedIn": bool(s.get("loggedIn")),
                            "device": s.get("device", ""),
                            "expires": int(s.get("expires") or 0),
                            "carOnline": s.get("car") is not None}
            if expired_car is not None:
                _notify_logout(expired_car)
            self._send(200, resp)
        elif u.path == "/health":
            with lock:
                n = len(sessions)
            self._send(200, {"ok": True, "sessions": n})
        else:
            self._send(404, {"ok": False, "err": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        body = self._json_body()
        if body is None:
            self._send(400, {"ok": False, "err": self._body_err})
            return
        if u.path == "/api/join":
            sid, token = self._str(body, "sid"), self._str(body, "token")
            expired_car = None
            with lock:
                s = sessions.get(sid)
                if not s:
                    resp = {"ok": False, "err": "会话不存在或已过期"}
                else:
                    expired_car = _expire_locked(s)
                    if not _eq(s.get("token"), token):
                        resp = {"ok": False, "err": "配对码错误或已使用"}
                    else:
                        s["token"] = None  # 一次性
                        s["phoneToken"] = secrets.token_urlsafe(18)
                        s["last"] = now()
                        resp = {"ok": True, "phoneToken": s["phoneToken"],
                                "device": s.get("device", ""),
                                "loggedIn": bool(s.get("loggedIn")),
                                "expires": int(s.get("expires") or 0)}
            if expired_car is not None:
                _notify_logout(expired_car)
            self._send(200, resp)
        elif u.path == "/api/login":
            sid, pt = self._str(body, "sid"), self._str(body, "phoneToken")
            with lock:
                s, expired_car = self._auth_locked(sid, pt)
                if not s:
                    resp, car, expires = {"ok": False, "err": "会话无效或登录已过期，请重新扫码"}, None, 0
                else:
                    s["loggedIn"] = True
                    s["expires"] = now() + LOGIN_TTL
                    s["last"] = now()
                    car, expires = s.get("car"), int(s["expires"])
                    resp = {"ok": True, "loggedIn": True, "expires": expires,
                            "device": s.get("device", "")}
            if expired_car is not None:
                _notify_logout(expired_car)
            if car:
                try:
                    car.send_text(json.dumps({"type": "login", "expires": expires}))
                except Exception:
                    pass  # 车机离线时靠 resume 的 session.loggedIn 解锁
            self._send(200, resp)
        elif u.path == "/api/logout":
            sid, pt = self._str(body, "sid"), self._str(body, "phoneToken")
            with lock:
                s = sessions.get(sid)
                if not s or not _eq(s.get("phoneToken"), pt):
                    resp, car = {"ok": False, "err": "会话无效"}, None
                else:
                    s["loggedIn"] = False
                    s["expires"] = 0
                    s["phoneToken"] = None
                    s["last"] = now()
                    car = s.get("car")
                    resp = {"ok": True, "loggedIn": False}
            _notify_logout(car)
            self._send(200, resp)
        elif u.path == "/api/send":
            sid, pt = self._str(body, "sid"), self._str(body, "phoneToken")
            payload = body.get("payload", "")
            if not isinstance(payload, str) or not payload:
                self._send(200, {"ok": False, "err": "消息格式错误"})
                return
            if not payload.startswith("enc:"):
                # 明文两端一致拒绝：plain: 会泄漏 API Key 且可被伪造。
                self._send(200, {"ok": False, "err": "明文模式已禁用：请用 HTTPS 打开手机页（中继需 wss:// 部署）后重新扫码"})
                return
            with lock:
                s, expired_car = self._auth_locked(sid, pt)
                if not s:
                    resp, car = {"ok": False, "err": "登录已过期，请重新扫码" if expired_car is not None
                                 else "会话无效"}, None
                elif not s.get("loggedIn"):
                    resp, car = {"ok": False, "err": "未登录，请先确认登录"}, None
                else:
                    car = s.get("car")
                    s["last"] = now()
                    resp = None
            if expired_car is not None:
                _notify_logout(expired_car)
            if resp is not None:
                self._send(200, resp)
                return
            if not car:
                self._send(200, {"ok": False, "err": "车机不在线"})
                return
            try:
                car.send_text(json.dumps(
                    {"type": "phone", "payload": payload}, ensure_ascii=False))
                self._send(200, {"ok": True})
            except Exception as e:
                self._send(200, {"ok": False, "err": str(e)})
        elif u.path == "/api/search":
            sid, pt = self._str(body, "sid"), self._str(body, "phoneToken")
            q = self._str(body, "q")[:200]
            with lock:
                s, expired_car = self._auth_locked(sid, pt)
                ok = bool(s and s.get("loggedIn"))
                device = s.get("device", "") if s else ""
            if expired_car is not None:
                _notify_logout(expired_car)
            if not ok:
                self._send(200, {"ok": False, "err": "未登录"})
                return
            query = (device + " " + q).strip() if q else device
            results = web_search(query)
            self._send(200, {"ok": True, "query": query, "results": results})
        else:
            self._send(404, {"ok": False, "err": "not found"})

    def handle_car_ws(self):
        key = self.headers.get("Sec-WebSocket-Key")
        if not key:
            self._send(400, {"ok": False, "err": "need websocket"})
            return
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True
        if CAR_IDLE_TIMEOUT > 0:
            # 半开死连接（车机断网/NAT 失效）靠这个发现：无帧超时即断，
            # carOnline 变假，手机 send 不再假装送达。车机 25 秒一 ping。
            self.connection.settimeout(CAR_IDLE_TIMEOUT)
        ws = WSConn(self.connection)
        sid = None
        frag = b""
        try:
            while True:
                opcode, payload, fin = ws.recv()
                if opcode is None or opcode == 0x8:
                    break
                if opcode in (0x9, 0xA) and sid:
                    # 心跳算活动：在线等扫码的 pending 会话不能被清理掉
                    with lock:
                        if sid in sessions:
                            sessions[sid]["last"] = now()
                if opcode == 0x9:
                    # pong (payloads over 125 bytes need extended length)
                    n = len(payload)
                    if n < 126:
                        head = bytes([0x8A, n])
                    elif n < 65536:
                        head = bytes([0x8A, 126]) + struct.pack(">H", n)
                    else:
                        head = bytes([0x8A, 127]) + struct.pack(">Q", n)
                    with ws.wlock:
                        ws.sock.sendall(head + payload)
                    continue
                if opcode == 0xA:
                    continue
                if opcode in (0x1, 0x2, 0x0):
                    if len(frag) + len(payload) > MAX_WS_MSG:
                        break  # 分片累计超上限：断开，防无界缓冲吃内存
                    frag += payload
                    if not fin:
                        continue  # wait for the remaining fragments
                    try:
                        msg = json.loads(frag.decode("utf-8"))
                    except Exception:
                        frag = b""
                        continue
                    frag = b""
                    if not isinstance(msg, dict):
                        continue  # 畸形消息忽略，不许打断连接
                    t = msg.get("type")
                    if t == "hello":
                        reply, sid, old_car = self._hello(ws, sid, msg)
                        ws.send_text(json.dumps(reply, ensure_ascii=False))
                        if old_car is not None and old_car is not ws:
                            old_car.close()  # 同会话只留最新一条车机连接
                    elif t == "new_token" and sid:
                        with lock:
                            s = sessions.get(sid)
                            if s and s.get("car") is ws:
                                s["token"] = secrets.token_urlsafe(8)
                                s["phoneToken"] = None
                                s["loggedIn"] = False
                                s["expires"] = 0
                                s["to_phone"] = []
                                s["last"] = now()
                                token = s["token"]
                            else:
                                token = None
                        if token:
                            ws.send_text(json.dumps({"type": "token", "token": token}))
                    elif t == "logout" and sid:
                        with lock:
                            s = sessions.get(sid)
                            if s and s.get("car") is ws:
                                # 清登录态，手机经 poll 的 loggedIn=false 得知；
                                # phoneToken 保留可重新确认登录，强制重扫用 new_token
                                s["loggedIn"] = False
                                s["expires"] = 0
                                s["last"] = now()
                    elif t == "car" and sid:
                        payload = msg.get("payload", "")
                        if not isinstance(payload, str) or not payload:
                            continue
                        if not payload.startswith("enc:"):
                            continue  # 明文回传一律丢弃（两端一致拒绝）
                        with lock:
                            s = sessions.get(sid)
                            if s and s.get("car") is ws:
                                s["to_phone"].append(payload)
                                # 条数+总长双上限，丢最旧（state 会被新 state 覆盖）
                                while len(s["to_phone"]) > 50 or \
                                        sum(len(x) for x in s["to_phone"]) > MAX_QUEUE_BYTES:
                                    if len(s["to_phone"]) <= 1:
                                        break
                                    s["to_phone"].pop(0)
                                s["last"] = now()
        except Exception:
            pass
        finally:
            if sid:
                with lock:
                    s = sessions.get(sid)
                    if s and s.get("car") is ws:
                        s["car"] = None
            ws.close()

    def _hello(self, ws, prev_sid, msg):
        """处理 hello，返回 (session 回复, 本连接绑定的 sid, 需关闭的旧连接)。"""
        device = msg.get("device", "")
        device = device[:128] if isinstance(device, str) else ""
        resume_sid = msg.get("resumeSid", "")
        resume_sid = resume_sid if isinstance(resume_sid, str) else ""
        resume_token = msg.get("resumeToken", "")
        resume_token = resume_token if isinstance(resume_token, str) else ""
        with lock:
            if prev_sid and prev_sid != resume_sid:
                old = sessions.get(prev_sid)
                if old and old.get("car") is ws:
                    old["car"] = None
            s = sessions.get(resume_sid) if resume_sid else None
            resumed = False
            if s and _eq(s.get("resumeToken"), resume_token):
                # 登录过期清登录态但会话保留；pending 超时无活动视为会话过期
                _expire_locked(s)
                if s.get("loggedIn") or now() - s["last"] <= PENDING_TTL:
                    resumed = True
                else:
                    sessions.pop(resume_sid, None)
                    s = None
            else:
                s = None
            if resumed:
                old_car = s.get("car")
                s["car"] = ws
                if device:
                    s["device"] = device
                s["last"] = now()
                # 配对 token 未被消费则原样返回：车机重连后二维码不变，
                # 正在扫的旧码仍有效（置空会逼车机 new_token 作废旧码）。
                # 已消费（手机已加入/已登录）才置空，车机据此决定是否出新码。
                reply = {"type": "session", "sid": resume_sid,
                         "token": s.get("token") or "",
                         "resumeToken": s["resumeToken"],
                         "loggedIn": bool(s.get("loggedIn")),
                         "expires": int(s.get("expires") or 0),
                         "resumed": True}
                return reply, resume_sid, old_car
            sid = secrets.token_urlsafe(6)
            token = secrets.token_urlsafe(8)
            resume_token_new = secrets.token_urlsafe(18)
            sessions[sid] = {
                "car": ws, "token": token, "phoneToken": None,
                "resumeToken": resume_token_new, "device": device,
                "loggedIn": False, "expires": 0,
                "to_phone": [], "last": now(),
            }
            reply = {"type": "session", "sid": sid, "token": token,
                     "resumeToken": resume_token_new,
                     "loggedIn": False, "expires": 0, "resumed": False}
            return reply, sid, None


class RelayServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128  # 默认 backlog=5，并发连接（重连+poll）会被 RST

    def handle_error(self, request, client_address):
        # 客户端断连/超时是常态，别把 traceback 刷进 relay.log
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("PORT", "8765"))
    threading.Thread(target=cleanup, daemon=True).start()
    server = RelayServer(("0.0.0.0", port), Handler)
    print("AI relay v2 listening on 0.0.0.0:%d" % port, flush=True)
    print("车机中继地址填: ws://<服务器IP或域名>:%d/car" % port, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
