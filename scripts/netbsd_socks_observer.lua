-- Runs in NetBSD base Lua. The caller supplies client, listeners and capture as literals.
-- The pcap pipe stays inside the VM. Never serialize a packet or socket table.
local function emit(s)
    io.write(s, "\n")
    io.flush()
end
local function fail(kind)
    emit('{"event":"FAIL","reason":"'..kind..'"}')
    os.exit(1)
end
local function number(s,i)
    return (string.unpack(">I2",s,i))
end
local function ip(s,i)
    return string.format("%d.%d.%d.%d", s:byte(i,i+3))
end
local function address(s,i,v6)
    if not v6 then return ip(s,i) end
    local octets = {}
    for j=i,i+15,2 do octets[#octets+1]=string.format("%x",number(s,j)) end
    return table.concat(octets,":")
end
local function sockets(listening)
    local f = io.popen("/usr/bin/sockstat -4 -n "..(listening and "-l" or "-c"),"r")
    if not f then fail("listener") end
    local found = {}
    for line in f:lines() do
        local pid,src,dst = line:match("^%s*%S+%s+3proxy%s+(%d+)%s+%d+%s+tcp%s+(%S+)%s+(%S+)%s*$")
        if pid then
            local a,p = src:match("^(%d+%.%d+%.%d+%.%d+)[%.:](%d+)$")
            if a then
                local key = a..":"..p
                if found[key] then found[key]={} else found[key]={pid=pid,peer=dst} end
            end
        end
    end
    if not f:close() then fail("listener") end
    return found
end
local nextcheck = 0
local function check()
    if os.time() < nextcheck then return end
    local live = sockets(true)
    for endpoint,owner in pairs(listeners) do
        local pid = live[endpoint] and live[endpoint].pid
        if not pid or (owner~=true and owner~=pid) then fail("listener") end
        listeners[endpoint]=pid
    end
    nextcheck = os.time()+10
end
local function quoted(text)
    if text then return '"'..text..'"' end
    return "null"
end
local function output(row,event,ts,extra)
    local result = string.format('{"event":"%s","ts":%d,"client":"%s","client_port":%d,"proxy":"%s","proxy_port":%d,"domain":%s,"ip":%s,"port":%d',
        event,ts,client,row.cport,row.proxy,row.pport,quoted(row.domain),quoted(row.ip),row.port)
    if event~="CONNECT" then result=result..',"ms":'..math.max(0,(ts-row.ts)//1000) end
    emit(result..(row.reply or "")..(extra or "").."}")
end
local flows,count={},0
local function packet(packet,ts)
    if #packet<54 or number(packet,13)~=0x800 or packet:byte(24)~=6 or packet:byte(15)>>4~=4
        or number(packet,21)&0x3fff~=0 then return end
    local stop = number(packet,17)+14
    local tcp = 15+(packet:byte(15)&15)*4
    if tcp<35 or tcp+19>stop or stop>#packet then return end
    local src,dst=ip(packet,27),ip(packet,31)
    local outgoing=src==client
    if not outgoing and dst~=client then return end
    local sp,dp,seq,ack=string.unpack(">I2I2I4I4",packet,tcp)
    local proxy,pport,cport=outgoing and dst or src,outgoing and dp or sp,outgoing and sp or dp
    local owner=listeners[proxy..":"..pport]
    if not owner then return end
    local offset=(packet:byte(tcp+12)>>4)*4
    if offset<20 or tcp+offset>stop+1 then return end
    local flags=packet:byte(tcp+13)
    local data=packet:sub(tcp+offset,stop)
    local key=proxy..":"..pport..":"..cport
    local row=flows[key]
    if outgoing and flags&18==2 and #data==0 then
        if not row then
            if count>=4096 then flows,count={},0 end
            count=count+1
        end
        flows[key]={cport=cport,proxy=proxy,pport=pport}
    elseif row and flags&5~=0 and #data==0 then
        flows[key],count=nil,count-1
        if not row.ts then return end
        local extra
        if flags&4==0 and flags&16~=0 and row.success then
            local tx,rx=outgoing and seq or ack,outgoing and ack or seq
            extra=string.format(',"tx_mod32":%d,"rx_mod32":%d',(tx-row.req)&0xffffffff,(rx-row.res)&0xffffffff)
        end
        output(row,flags&4~=0 and "RESET" or "FIN",ts,extra)
    elseif row and outgoing and not row.ts and #data>=8 and data:sub(1,3)=="\5\1\0" then
        local kind=data:byte(4)
        if kind==3 and #data==data:byte(5)+7 then
            local name=data:sub(6,-3)
            if #name>254 or not name:match("^[A-Za-z0-9_][A-Za-z0-9_.-]*$") then return end
            row.domain=name:lower()
        elseif (kind==1 and #data==10) or (kind==4 and #data==22) then
            row.ip=address(data,5,kind==4)
        else return end
        row.port,row.ts,row.req=number(data,#data-1),ts,(seq+#data)&0xffffffff
        output(row,"CONNECT",ts)
    elseif row and not outgoing and row.ts and ack==row.req and not row.reply then
        local version,code,reserved,kind=data:byte(1,4)
        if not ((kind==1 and #data==10) or (kind==4 and #data==22))
            or version~=5 or code>8 or reserved~=0 then return end
        row.reply=',"code":'..code
        row.res=(seq+#data)&0xffffffff
        if code==0 then
            row.success=true
            local bind,port=address(data,5,kind==4),number(data,#data-1)
            row.reply=row.reply..string.format(',"bind":"%s","bind_port":%d',bind,port)
            if row.domain and port>0 then
                local socket=sockets(false)[bind..":"..port]
                if socket and socket.pid==owner then
                    local addr,dport=socket.peer:match("^(%d+%.%d+%.%d+%.%d+)[%.:](%d+)$")
                    if tonumber(dport)==row.port then row.ip=addr end
                end
            end
        end
        output(row,code==0 and "OK" or "ERROR",ts)
        row.ts=ts
    end
end

check()
-- popen inherits SSH stdin. Only the supervisor reads it after the bootstrap.
-- Only tcpdump keeps the pipe open, so a failed capture immediately yields EOF.
local stream=io.popen(capture..[[ </dev/null 2>/dev/null &
pid=$!
exec 1>&-
trap 'kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null' EXIT
trap 'exit 1' HUP TERM INT
read -r line
]],"r")
if not stream then fail("capture") end
local header=stream:read(24)
if not header or #header~=24 or string.unpack("<I4",header)~=0xa1b2c3d4
        or string.unpack("<I4",header,21)~=1 then fail("capture") end
emit('{"event":"READY"}')
while true do
    local h=stream:read(16)
    if not h or #h~=16 then fail("capture") end
    local sec,usec,size,length=string.unpack("<I4I4I4I4",h)
    if size<1 or size>384 or size>length or usec>=1000000 then fail("format") end
    local frame=stream:read(size)
    if not frame or #frame~=size then fail("format") end
    check()
    packet(frame,sec*1000000+usec)
end
