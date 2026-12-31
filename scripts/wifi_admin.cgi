# DEPRECATED. Web administration is disabled. Historical source only.
# #!/usr/bin/python3 -I
# """One HTTP request on a BusyBox nc connection. Secrets never enter argv."""
# import fcntl
# import html
# import os
# import re
# import socket
# import sys
# import tempfile
# import time
# from http import HTTPStatus
# from string import Template
# from urllib.parse import parse_qs
#
# PAGE = Template('''
# <!doctype html><html><head><meta charset="utf-8"><title>sys-net Wi-Fi</title><meta name="netvm-radio" content="$RADIO"><meta name="netvm-associated" content="$ASSOCIATED">
# <style>body{font-family:sans-serif;background:#111;color:#eee;max-width:640px;margin:30px auto;padding:20px}
# input,select,button{width:100%;padding:10px;margin:6px 0;background:#222;color:#fff;border:1px solid #444;box-sizing:border-box}
# button{background:#2b6cb0;cursor:pointer;font-weight:bold} button.sm{width:auto;padding:5px 10px;margin:0 2px;font-size:12px}
# button.del{background:#9b2c2c} .row{display:flex;justify-content:space-between;align-items:center;padding:8px;border-bottom:1px solid #333;background:#1a1a1a}
# pre{background:#000;padding:12px;overflow:auto;font-size:12px}</style></head>
# <body><h2>sys-net // Управление Wi-Fi ($IFACE)</h2>
# <h3>Сохранённые сети (автоподключение при старте):</h3>
# $SAVED_HTML
# <h3>Добавить / подключиться к новой сети:</h3>
# <form method="POST" action="/cgi-bin/wifi_admin.cgi">
#   <label>Эфир (<a href="/cgi-bin/wifi_admin.cgi" style="color:#63b3ed">обновить скан</a>):</label>
#   <select name="ssid">$OPTIONS</select>
#   <input type="text" name="custom_ssid" placeholder="Или введите SSID вручную">
#   <input type="password" name="psk" placeholder="Пароль Wi-Fi (пусто для открытой сети)">
#   <button type="submit">Подключиться и сохранить</button>
# </form>
# <form method="POST" action="/cgi-bin/wifi_admin.cgi">
#   <input type="hidden" name="action" value="disconnect">
#   <button type="submit" style="background:#742a2a">Отключиться от текущей</button>
# </form>
# <h3>Статус интерфейса:</h3><pre>$STATUS_HTML</pre></body></html>
# ''')
#
#
# class WifiError(Exception):
#     pass
#
#
# def control(command):
#     with tempfile.TemporaryDirectory(dir='/run') as folder, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
#         sock.settimeout(3)
#         sock.bind(folder+'/client')
#         sock.connect('/var/run/wpa_supplicant/wlan0')
#         sock.send(command.encode())
#         reply = sock.recv(65536).decode(errors='replace').rstrip('\n')
#     if not reply or reply.startswith(('FAIL','UNKNOWN COMMAND')):
#         raise WifiError(command.split()[0])
#     return reply
#
#
# def ok(command):
#     if control(command) != 'OK':
#         raise WifiError(command.split()[0])
#
#
# def update(fields):
#     action = fields.get('action','add')
#     if action == 'disconnect':
#         ok('DISCONNECT')
#         return
#     if action in ('select','remove'):
#         nid = fields.get('id','')
#         if not re.fullmatch('[0-9]{1,9}',nid):
#             raise ValueError
#         ok(('SELECT_NETWORK ' if action=='select' else 'REMOVE_NETWORK ')+nid)
#         ok('SAVE_CONFIG')
#         return
#     ssid = fields.get('custom_ssid') or fields.get('ssid','')
#     password = fields.get('psk','')
#     if (action != 'add' or not 1 <= len(ssid.encode()) <= 32 or
#             re.search(r'[\x00-\x1f\x7f]',ssid+password)):
#         raise ValueError
#     if not password:
#         security = 'key_mgmt NONE'
#     elif re.fullmatch('[a-fA-F0-9]{64}',password):
#         security = 'psk '+password
#     elif 8 <= len(password.encode()) <= 63:
#         security = 'psk "'+password+'"'
#     else:
#         raise ValueError
#     status = dict(line.split('=',1) for line in control('STATUS').splitlines() if '=' in line)
#     old = status.get('id','')
#     nid = control('ADD_NETWORK')
#     if not re.fullmatch('[0-9]+',nid):
#         raise WifiError('ADD_NETWORK')
#     selected = False
#     try:
#         ok(f'SET_NETWORK {nid} ssid {ssid.encode().hex()}')
#         ok(f'SET_NETWORK {nid} {security}')
#         ok('SELECT_NETWORK '+nid)
#         selected = True
#         ok('SAVE_CONFIG')
#     except (WifiError,OSError):
#         ok('REMOVE_NETWORK '+nid)
#         if selected and re.fullmatch('[0-9]+',old):
#             ok('SELECT_NETWORK '+old)
#         raise
#
#
# def page():
#     radio = 'unavailable'
#     try:
#         scan = control('SCAN')
#         if scan != 'OK':
#             raise WifiError('SCAN')
#         time.sleep(1)
#         status = control('STATUS')
#         if control('PING')!='PONG' or not any(line.startswith('wpa_state=') for line in status.splitlines()):
#             raise WifiError('STATUS')
#         results = control('SCAN_RESULTS').splitlines()[1:]
#         networks = control('LIST_NETWORKS').splitlines()[1:]
#         radio = 'ready'
#     except (WifiError,OSError):
#         status = 'Нет ответа Wi-Fi. Проверьте wlan0 и wpa_supplicant.'
#         results, networks = [], []
#     options, saved = [], []
#     for line in results:
#         parts = line.split('\t',4)
#         if len(parts)==5 and parts[4]:
#             _,_,signal,flags,ssid = map(html.escape,parts)
#             options.append(f'<option value="{ssid}">{ssid} ({signal} dBm) {flags}</option>')
#     for line in networks:
#         parts = line.split('\t')
#         if len(parts)!=4 or not parts[0].isdigit():
#             continue
#         nid,ssid,_,flags = map(html.escape,parts)
#         saved.append(f'<div class="row">#{nid} {ssid} {flags}<span class="btns">')
#         for action,title in [('select','Подключить'),('remove','Удалить')]:
#             saved.append(f'<form method="POST"><input type="hidden" name="id" value="{nid}">'
#                          f'<button name="action" value="{action}">{title}</button></form>')
#         saved.append('</span></div>')
#     return PAGE.substitute(ASSOCIATED='yes' if 'wpa_state=COMPLETED' in status.splitlines() else 'no', RADIO=radio, IFACE='wlan0', STATUS_HTML=html.escape(status),
#                            OPTIONS=''.join(options),SAVED_HTML=''.join(saved) or 'Нет сохранённых сетей')
#
#
# def request(stream):
#     data = stream.readline(1025).split()
#     if len(data)!=3 or data[1] not in (b'/',b'/cgi-bin/wifi_admin.cgi'):
#         return 400,''
#     headers = {}
#     for _ in range(32):
#         row = stream.readline(1025)
#         if row in (b'\r\n',b'\n'):
#             break
#         name, sep, value = row.partition(b':')
#         name = name.lower()
#         if len(row)>1024 or not sep or name in headers:
#             return 400,''
#         headers[name] = value.strip()
#     else:
#         return 400,''
#     if data[0]==b'GET':
#         if data[1]==b'/cgi-bin/wifi_admin.cgi':
#             body=page()
#             if '<meta name="netvm-radio" content="ready">' not in body:
#                 return 503,body
#             return 200,body
#         return 200,page()
#     if data[0]!=b'POST':
#         return 405,''
#     host = headers.get(b'host',b'')
#     if not re.fullmatch(rb'(127\.0\.0\.1|localhost):[1-9][0-9]{0,4}',host) or headers.get(b'origin') != b'http://'+host:
#         return 403,''
#     size = headers.get(b'content-length',b'')
#     if (not re.fullmatch(rb'[0-9]{1,4}',size) or not 0<int(size)<=2048 or b'transfer-encoding' in headers
#             or headers.get(b'content-type',b'').split(b';')[0]!=b'application/x-www-form-urlencoded'):
#         return 400,''
#     body = stream.read(int(size))
#     if len(body)!=int(size) or re.search(rb'%(?![a-fA-F0-9]{2})',body):
#         return 400,''
#     values = parse_qs(body.decode('ascii'),strict_parsing=True,errors='strict',keep_blank_values=True,max_num_fields=6)
#     if any(len(v)!=1 for v in values.values()):
#         return 400,''
#     with open('/run/netvm-wifi.lock','a') as lock:
#         fcntl.flock(lock,fcntl.LOCK_EX)
#         update({k:v[0] for k,v in values.items()})
#     return 303,''
#
#
# if __name__ == '__main__':
#     os.umask(0o077)
#     try:
#         code,body = request(sys.stdin.buffer)
#     except ValueError:
#         code,body = 400,'Проверьте SSID и пароль.'
#     except (WifiError,OSError):
#         code,body = 503,'Операция Wi-Fi завершилась ошибкой. Проверьте состояние подключения.'
#     location = 'Location: /cgi-bin/wifi_admin.cgi\r\n' if code==303 else ''
#     payload=body.encode()
#     sys.stdout.buffer.write((f'HTTP/1.1 {code} {HTTPStatus(code).phrase}\r\n{location}'
#         'Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n'
#         f'Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n').encode()+payload)
