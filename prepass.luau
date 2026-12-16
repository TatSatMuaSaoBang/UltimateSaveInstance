assert(getscriptbytecode, "executor does not support getscriptbytecode")

local HttpRequest = request or http_request
assert(HttpRequest, "executor does not support an http request function")

local cloneref = cloneref or function(o) return o end

local game = cloneref(game)
local workspace = cloneref(workspace)

local HttpService = cloneref(game:GetService("HttpService"))
local RunService = cloneref(game:GetService("RunService"))

local CoreContainers = {}
for _, ServiceName in next, { "CoreGui", "CorePackages", "RobloxReplicatedStorage", "RobloxLocalReplicatedStorage" } do
    local Ok, Service = pcall(game.GetService, game, ServiceName)
    if Ok and Service then
        CoreContainers[#CoreContainers + 1] = cloneref(Service)
    end
end

local function IsCoreInstance(o)
    for _, Container in next, CoreContainers do
        local Ok, Res = pcall(function() return o == Container or o:IsDescendantOf(Container) end)
        if Ok and Res then return true end
    end
    local OkLocked, Locked = pcall(function() return o.RobloxLocked end)
    if OkLocked and Locked then return true end
    return false
end

local Config = {
    -- The v2 endpoint documents a limit of 500 requests per minute.
    RequestsPerMinute = 480,
    MaxInFlight = 30,
    RequestTimeout = 20,
    -- Transient failures (timeouts, network errors, HTTP 408/429/5xx) are retried.
    MaxRetries = 2,
    RetryDelay = 2, -- seconds; multiplied by the attempt number, or the server's Retry-After.
    ApiUrl  = "https://api.lua.expert/v1/decompile",
    DecompilerOptions = nil, -- Optional v2 options, merged by the server.
    IgnoreCache = false,
    CacheFolder = "usiprepass_cache",
    CacheExpirySeconds = 7 * 24 * 60 * 60,
    Verbose = true,
}

local DefaultConfig = {}
for k, v in next, Config do
    DefaultConfig[k] = v
end

-- Base64 ---------------------------------------------------------------

local B64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local B64Codes = table.create(64)
for i = 0, 63 do
    B64Codes[i] = string.byte(B64Alphabet, i + 1)
end

local UseBuffer = type(buffer) == "table"
    and type(buffer.fromstring) == "function"
    and type(buffer.create) == "function"
    and type(buffer.tostring) == "function"
    and type(buffer.readu8) == "function"
    and type(buffer.writeu8) == "function"

-- Fallback used when the executor has no usable base64 function. The previous
-- bit-string version needed ~1.3 s of unyielding CPU per MB; this one needs ~30 ms.
local function Base64Lua(Data)
    local N = #Data
    if N == 0 then return "" end
    local Full = N - N % 3
    local Rem = N - Full
    local rshift, band = bit32.rshift, bit32.band

    if UseBuffer then
        local Src = buffer.fromstring(Data)
        local Dst = buffer.create((Full / 3 + (Rem > 0 and 1 or 0)) * 4)
        local i, o = 0, 0
        while i < Full do
            local v = buffer.readu8(Src, i) * 65536 + buffer.readu8(Src, i + 1) * 256 + buffer.readu8(Src, i + 2)
            buffer.writeu8(Dst, o, B64Codes[rshift(v, 18)])
            buffer.writeu8(Dst, o + 1, B64Codes[band(rshift(v, 12), 63)])
            buffer.writeu8(Dst, o + 2, B64Codes[band(rshift(v, 6), 63)])
            buffer.writeu8(Dst, o + 3, B64Codes[band(v, 63)])
            i += 3
            o += 4
        end
        if Rem == 1 then
            local v = buffer.readu8(Src, i) * 65536
            buffer.writeu8(Dst, o, B64Codes[rshift(v, 18)])
            buffer.writeu8(Dst, o + 1, B64Codes[band(rshift(v, 12), 63)])
            buffer.writeu8(Dst, o + 2, 61)
            buffer.writeu8(Dst, o + 3, 61)
        elseif Rem == 2 then
            local v = buffer.readu8(Src, i) * 65536 + buffer.readu8(Src, i + 1) * 256
            buffer.writeu8(Dst, o, B64Codes[rshift(v, 18)])
            buffer.writeu8(Dst, o + 1, B64Codes[band(rshift(v, 12), 63)])
            buffer.writeu8(Dst, o + 2, B64Codes[band(rshift(v, 6), 63)])
            buffer.writeu8(Dst, o + 3, 61)
        end
        return buffer.tostring(Dst)
    end

    local Byte, Char = string.byte, string.char
    local Parts, P = table.create(math.ceil(N / 3)), 0
    for i = 1, Full, 3 do
        local a, b, c = Byte(Data, i, i + 2)
        local v = a * 65536 + b * 256 + c
        P += 1
        Parts[P] = Char(B64Codes[rshift(v, 18)], B64Codes[band(rshift(v, 12), 63)], B64Codes[band(rshift(v, 6), 63)], B64Codes[band(v, 63)])
    end
    if Rem == 1 then
        local v = Byte(Data, Full + 1) * 65536
        P += 1
        Parts[P] = Char(B64Codes[rshift(v, 18)], B64Codes[band(rshift(v, 12), 63)], 61, 61)
    elseif Rem == 2 then
        local a, b = Byte(Data, Full + 1, Full + 2)
        local v = a * 65536 + b * 256
        P += 1
        Parts[P] = Char(B64Codes[rshift(v, 18)], B64Codes[band(rshift(v, 12), 63)], B64Codes[band(rshift(v, 6), 63)], 61)
    end
    return table.concat(Parts)
end

-- Executors disagree on where their base64 encoder lives and some mishandle
-- binary data, so a candidate is only used if it encodes a binary probe correctly.
local B64Probe = "\0\1\2\255\254"
local B64Expected = "AAEC//4="

local function ResolveBase64Encoder()
    local Ok, Candidates = pcall(function()
        return {
            crypt and crypt.base64encode or false,
            crypt and crypt.base64_encode or false,
            crypt and crypt.base64 and crypt.base64.encode or false,
            base64 and base64.encode or false,
            base64_encode or false,
            base64encode or false,
        }
    end)
    if Ok then
        for i = 1, 6 do
            local Fn = Candidates[i]
            if type(Fn) == "function" then
                local CallOk, Out = pcall(Fn, B64Probe)
                if CallOk and Out == B64Expected then
                    return Fn
                end
            end
        end
    end
    return Base64Lua
end

local Base64Encode = ResolveBase64Encoder()

local WriteFile  = writefile  or write_file
local ReadFile   = readfile   or read_file
local DeleteFile = delfile    or del_file or remove_file
local MakeFolder = makefolder or make_folder

-- Hashing --------------------------------------------------------------

local TWO32 = 4294967296
local BitXor = bit32.bxor

-- Two FNV-1a accumulators (different offset and prime) give a 64-bit key from
-- one pass. The primes are 2^24 + 403 and 2^24 + 43, so x * prime mod 2^32 is
-- x * 403 + (x mod 256) * 2^24; every intermediate stays below 2^53, which keeps
-- the arithmetic exact without a function call per byte.
--
-- It hashes bytes, not 32-bit words: xoring a whole word into an FNV state lets
-- bit 31 of any word influence only bit 31 of the result, so inputs that differ
-- only in high bits collide (two flipped top bits cancelled out exactly).
local function HashPair(Data)
    local A, B = 2166136261, 84696351
    local Byte = string.byte
    local N = #Data
    local i = 1

    while i + 7 <= N do
        local b1, b2, b3, b4, b5, b6, b7, b8 = Byte(Data, i, i + 7)
        local x, y
        x = BitXor(A, b1); A = (x * 403 + (x % 256) * 16777216) % TWO32
        y = BitXor(B, b1); B = (y * 43 + (y % 256) * 16777216) % TWO32
        x = BitXor(A, b2); A = (x * 403 + (x % 256) * 16777216) % TWO32
        y = BitXor(B, b2); B = (y * 43 + (y % 256) * 16777216) % TWO32
        x = BitXor(A, b3); A = (x * 403 + (x % 256) * 16777216) % TWO32
        y = BitXor(B, b3); B = (y * 43 + (y % 256) * 16777216) % TWO32
        x = BitXor(A, b4); A = (x * 403 + (x % 256) * 16777216) % TWO32
        y = BitXor(B, b4); B = (y * 43 + (y % 256) * 16777216) % TWO32
        x = BitXor(A, b5); A = (x * 403 + (x % 256) * 16777216) % TWO32
        y = BitXor(B, b5); B = (y * 43 + (y % 256) * 16777216) % TWO32
        x = BitXor(A, b6); A = (x * 403 + (x % 256) * 16777216) % TWO32
        y = BitXor(B, b6); B = (y * 43 + (y % 256) * 16777216) % TWO32
        x = BitXor(A, b7); A = (x * 403 + (x % 256) * 16777216) % TWO32
        y = BitXor(B, b7); B = (y * 43 + (y % 256) * 16777216) % TWO32
        x = BitXor(A, b8); A = (x * 403 + (x % 256) * 16777216) % TWO32
        y = BitXor(B, b8); B = (y * 43 + (y % 256) * 16777216) % TWO32
        i += 8
    end

    while i <= N do
        local b = Byte(Data, i)
        local x = BitXor(A, b); A = (x * 403 + (x % 256) * 16777216) % TWO32
        local y = BitXor(B, b); B = (y * 43 + (y % 256) * 16777216) % TWO32
        i += 1
    end

    return A, B
end

local function HashString(Data)
    local A, B = HashPair(Data)
    return ("%08x%08x"):format(A, B)
end

local function CanonicalValue(Value)
    local Kind = type(Value)
    if Kind == "string" or Kind == "number" or Kind == "boolean" then
        return Kind .. ":" .. tostring(Value)
    end
    local Ok, Encoded = pcall(HttpService.JSONEncode, HttpService, Value)
    return Kind .. ":" .. (Ok and tostring(Encoded) or "?")
end

-- Sorted key list makes the signature stable across runs.
local function OptionsSignature(Options)
    if type(Options) ~= "table" then
        return "defaults"
    end
    local Keys = {}
    for Key in next, Options do
        if type(Key) == "string" then
            Keys[#Keys + 1] = Key
        end
    end
    if #Keys == 0 then
        return "defaults"
    end
    table.sort(Keys)
    local Parts = {}
    for i = 1, #Keys do
        local Key = Keys[i]
        Parts[i] = Key .. "=" .. CanonicalValue(Options[Key])
    end
    return table.concat(Parts, "\1")
end

-- Disk cache -----------------------------------------------------------

local FileCacheState
local FileCacheFolder
local FileCacheWarned = false

local function FileCacheReady()
    if FileCacheState == nil then
        FileCacheState = WriteFile ~= nil and ReadFile ~= nil
    end
    if not FileCacheState then
        return false
    end
    if FileCacheFolder ~= Config.CacheFolder then
        if MakeFolder then
            pcall(MakeFolder, Config.CacheFolder) -- Fails when the folder already exists.
        end
        FileCacheFolder = Config.CacheFolder
    end
    return true
end

local function CachePath(Key)
    return Config.CacheFolder .. "/" .. Key .. ".json"
end

-- A 200 response can still carry an empty body or a proxy error page.
local function IsUsableSource(Body)
    if type(Body) ~= "string" then
        return false
    end
    if not Body:find("%S") then
        return false
    end
    if Body:match("^%s*<") then
        return false
    end
    return true
end

local function ReadCacheEntry(Key)
    if not FileCacheReady() then
        return nil
    end
    local Path = CachePath(Key)
    local Ok, Raw = pcall(ReadFile, Path)
    if not Ok or type(Raw) ~= "string" or Raw == "" then
        return nil
    end

    local Decoded, Entry = pcall(HttpService.JSONDecode, HttpService, Raw)
    local Created = Decoded and type(Entry) == "table" and tonumber(Entry.created)
    local Source = type(Entry) == "table" and Entry.source
    if not Created or not IsUsableSource(Source) then
        if DeleteFile then pcall(DeleteFile, Path) end
        return nil
    end
    if os.time() - Created >= Config.CacheExpirySeconds then
        if DeleteFile then pcall(DeleteFile, Path) end
        return nil
    end
    return Source
end

local function WriteCacheEntry(Key, Source)
    if not FileCacheReady() then
        return
    end
    local Ok, Payload = pcall(HttpService.JSONEncode, HttpService, { created = os.time(), source = Source })
    if not Ok then
        return
    end
    local Written, WriteError = pcall(WriteFile, CachePath(Key), Payload)
    if not Written and not FileCacheWarned and Config.Verbose then
        FileCacheWarned = true
        warn("[prepass] cannot write the cache: " .. tostring(WriteError))
    end
end

local MemoryCache = {}
local KeyByBytecode = {}
local OptionsTag -- Hash of the decompiler options; reset whenever Config is replaced.

-- The length is part of the key as a cheap extra guard against hash collisions.
local function CacheKey(Bytecode)
    if not OptionsTag then
        OptionsTag = HashString(OptionsSignature(Config.DecompilerOptions)):sub(1, 8)
    end
    return HashString(Bytecode) .. "-" .. ("%x"):format(#Bytecode) .. "-" .. OptionsTag
end

-- The prepass and the decompile hook both key the same bytecode. Reuse the
-- computed key so each unique script is hashed once per session.
local function CacheKeyFor(Bytecode)
    local Key = KeyByBytecode[Bytecode]
    if not Key then
        Key = CacheKey(Bytecode)
        KeyByBytecode[Bytecode] = Key
    end
    return Key
end

local function LookupCached(Key)
    local Hit = MemoryCache[Key]
    if Hit then
        return Hit
    end
    if Config.IgnoreCache then
        return nil
    end
    Hit = ReadCacheEntry(Key)
    if Hit then
        MemoryCache[Key] = Hit
    end
    return Hit
end

local function StoreCached(Key, Source)
    MemoryCache[Key] = Source
    WriteCacheEntry(Key, Source)
end

-- API ------------------------------------------------------------------

-- os.clock() is a monotonic wall clock in Luau (QueryPerformanceCounter,
-- mach_absolute_time, CLOCK_MONOTONIC), despite the docs calling it CPU time.
local NextSlot = 0

local function AcquireRateSlot()
    local MinGap = 60 / Config.RequestsPerMinute
    local Now = os.clock()
    local MySlot = NextSlot > Now and NextSlot or Now
    NextSlot = MySlot + MinGap
    local Delay = MySlot - Now
    if Delay > 0 then
        task.wait(Delay)
    end
end

local function OneLine(Text, Max)
    return (tostring(Text):gsub("%s+", " "):sub(1, Max or 200))
end

local function HeaderValue(Headers, Name)
    if type(Headers) ~= "table" then
        return nil
    end
    for k, v in next, Headers do
        if type(k) == "string" and k:lower() == Name then
            return v
        end
    end
    return nil
end

-- Returns Ok, BodyOrReason, Retry, RetryAfter. Retry is false, true, or "rate"
-- when the server asked everyone to slow down.
local function SendOnce(Body)
    AcquireRateSlot()

    local Settled, Result = false, nil
    task.spawn(function()
        local Ok, Res = pcall(HttpRequest, {
            Url = Config.ApiUrl,
            Method = "POST",
            Headers = { ["content-type"] = "application/json" },
            Body = Body,
        })
        if not Settled then
            Settled = true
            Result = { Ok = Ok, Res = Res }
        end
    end)

    local Deadline = os.clock() + Config.RequestTimeout
    while not Settled and os.clock() < Deadline do
        task.wait(0.05)
    end

    if not Settled then
        Settled = true
        return false, "timeout", true
    end

    if not Result.Ok then
        return false, OneLine(Result.Res), true
    end
    local Response = Result.Res
    if type(Response) ~= "table" then
        return false, OneLine(Response), true
    end

    local Status = Response.StatusCode or Response.status_code
    local Text = Response.Body or Response.body
    if Status ~= 200 then
        local Retry = false
        if Status == 429 then
            Retry = "rate"
        elseif Status == 408 or (type(Status) == "number" and Status >= 500) then
            Retry = true
        end
        local After = tonumber(HeaderValue(Response.Headers or Response.headers, "retry-after"))
        return false, ("HTTP %s: %s"):format(tostring(Status), OneLine(Text)), Retry, After
    end
    if not IsUsableSource(Text) then
        return false, "unusable response body", true
    end
    return true, Text
end

local function DecompileViaAPI(Bytecode)
    local EncodedOk, EncodedScript = pcall(Base64Encode, Bytecode)
    if not EncodedOk or type(EncodedScript) ~= "string" then
        return false, OneLine(EncodedOk and "base64 encoder returned no string" or EncodedScript)
    end

    local RequestBody = { script = EncodedScript }
    if type(Config.DecompilerOptions) == "table" and next(Config.DecompilerOptions) then
        RequestBody.decompilerOptions = Config.DecompilerOptions
    end

    local BodyOk, Body = pcall(HttpService.JSONEncode, HttpService, RequestBody)
    if not BodyOk then
        return false, OneLine(Body)
    end

    local Attempts = 1 + Config.MaxRetries
    local Ok, Result, Retry, After
    for Attempt = 1, Attempts do
        -- Each attempt takes its own slot, so retries count against the rate limit.
        Ok, Result, Retry, After = SendOnce(Body)
        if Ok or not Retry or Attempt == Attempts then
            break
        end

        local Delay = math.min(After or (Config.RetryDelay * Attempt), 30)
        if Retry == "rate" then
            -- Push the shared slot clock so every worker backs off, not just this one.
            local ResumeAt = os.clock() + Delay
            if ResumeAt > NextSlot then
                NextSlot = ResumeAt
            end
        end
        task.wait(Delay)
    end
    return Ok, Result
end

local function RunPool(Items, Worker)
    local Total = #Items
    if Total == 0 then return end
    local NextIndex, Done = 1, 0

    -- A cached item never yields, so chaining task.spawn from one item to the
    -- next nests C calls per item and overflows the C stack. Loop instead.
    local function RunWorker()
        while true do
            local i = NextIndex
            if i > Total then return end
            NextIndex = i + 1

            local Ok, Err = pcall(Worker, Items[i])
            if not Ok and Config.Verbose then
                warn(("[prepass] worker error: %s"):format(tostring(Err)))
            end
            Done += 1
        end
    end

    for _ = 1, math.max(1, math.min(Config.MaxInFlight, Total)) do
        task.spawn(RunWorker)
    end
    while Done < Total do
        task.wait()
    end
end

local function ResolveName(o)
    local Ok, Name = pcall(function() return o:GetFullName() end)
    if Ok and type(Name) == "string" and Name ~= "" then
        return Name
    end
    local Ok2, Short = pcall(function() return o.Name end)
    return (Ok2 and Short) or "<unknown>"
end

local function GatherUniqueScripts(Scope)
    local Objs = {}

    local function Consider(o)
        if o:IsA("LuaSourceContainer") and not IsCoreInstance(o) then
            local IsServer = o:IsA("Script") and (o.RunContext == Enum.RunContext.Legacy or o.RunContext == Enum.RunContext.Server)
            if not IsServer then
                Objs[#Objs + 1] = cloneref(o)
            end
        end
    end

    -- Everything under game: ReplicatedFirst/Storage, StarterGui, StarterPlayer,
    -- StarterPack, Workspace and the live LocalPlayer (PlayerGui, PlayerScripts, Backpack).
    for _, o in next, game:GetDescendants() do
        Consider(o)
    end

    -- Modules that were required, wherever they ended up.
    if getloadedmodules then
        local OkM, Mods = pcall(getloadedmodules)
        if OkM and type(Mods) == "table" then
            for _, m in next, Mods do
                if not IsCoreInstance(m) then
                    Objs[#Objs + 1] = cloneref(m)
                end
            end
        end
    end

    -- Scripts and modules with no parent. Only worth fetching when the save will
    -- include them (USSI's NilInstances option), otherwise they just burn API quota.
    if Scope and Scope.IncludeNil and getnilinstances then
        local OkN, Nils = pcall(getnilinstances)
        if OkN and type(Nils) == "table" then
            for _, n in next, Nils do
                pcall(function()
                    Consider(n)
                    for _, d in next, n:GetDescendants() do
                        Consider(d)
                    end
                end)
            end
        end
    end

    local Seen, Unique = {}, {}
    for _, o in next, Objs do
        local Ok, Bc = pcall(getscriptbytecode, o)
        if Ok and type(Bc) == "string" and Bc ~= "" and not Seen[Bc] then
            Seen[Bc] = true
            Unique[#Unique + 1] = { Bytecode = Bc, Name = ResolveName(o) }
        end
    end
    return Unique
end

-- Progress UI ----------------------------------------------------------

local NoOpUi = { Update = function() end, Destroy = function() end }

local function CreateProgressUI(Total)
    if type(Drawing) ~= "table" and type(Drawing) ~= "userdata" then
        return NoOpUi
    end

    local State = { Done = 0, Dispatched = 0, Name = "" }
    local Objects = {}
    local Connection

    local Ok = pcall(function()
        local Camera = workspace.CurrentCamera and cloneref(workspace.CurrentCamera)
        local Viewport = (Camera and Camera.ViewportSize) or Vector2.new(1280, 720)
        local BarWidth, BarHeight = 420, 14
        local BarX = math.floor((Viewport.X - BarWidth) / 2)
        local BarY = 24

        local function Square(Color, Filled, Thickness)
            local S = Drawing.new("Square")
            S.Color = Color
            S.Filled = Filled
            S.Thickness = Thickness or 1
            S.Visible = true
            Objects[#Objects + 1] = S
            return S
        end

        local Bg = Square(Color3.fromRGB(20, 20, 20), true)
        Bg.Size = Vector2.new(BarWidth, BarHeight)
        Bg.Position = Vector2.new(BarX, BarY)
        Bg.Transparency = 0.85

        local DispatchedFill = Square(Color3.fromRGB(200, 160, 60), true)
        DispatchedFill.Size = Vector2.new(0, BarHeight)
        DispatchedFill.Position = Vector2.new(BarX, BarY)
        DispatchedFill.Transparency = 0.55

        local CompletedFill = Square(Color3.fromRGB(80, 180, 90), true)
        CompletedFill.Size = Vector2.new(0, BarHeight)
        CompletedFill.Position = Vector2.new(BarX, BarY)

        local Border = Square(Color3.fromRGB(220, 220, 220), false, 1)
        Border.Size = Vector2.new(BarWidth, BarHeight)
        Border.Position = Vector2.new(BarX, BarY)

        local function Text(Size, Color)
            local T = Drawing.new("Text")
            T.Size = Size
            T.Color = Color
            T.Center = true
            T.Outline = true
            T.Visible = true
            T.Text = ""
            Objects[#Objects + 1] = T
            return T
        end

        local Progress = Text(14, Color3.fromRGB(255, 255, 255))
        Progress.Position = Vector2.new(Viewport.X / 2, BarY + BarHeight + 4)
        Progress.Text = ("0 / %d"):format(Total)

        local Name = Text(13, Color3.fromRGB(200, 200, 200))
        Name.Position = Vector2.new(Viewport.X / 2, BarY + BarHeight + 22)

        Connection = RunService.RenderStepped:Connect(function()
            CompletedFill.Size = Vector2.new(BarWidth * (State.Done / Total), BarHeight)
            DispatchedFill.Size = Vector2.new(BarWidth * (State.Dispatched / Total), BarHeight)
            Progress.Text = ("%d / %d"):format(State.Done, Total)
            local Display = State.Name
            if #Display > 80 then
                Display = "..." .. Display:sub(-77)
            end
            Name.Text = Display
        end)
    end)

    if not Ok then
        if Connection then pcall(function() Connection:Disconnect() end) end
        for _, d in next, Objects do
            pcall(function() d:Remove() end)
        end
        return NoOpUi
    end

    return {
        Update = function(_, Done, Dispatched, ScriptName)
            State.Done = Done
            State.Dispatched = Dispatched
            if ScriptName then State.Name = ScriptName end
        end,
        Destroy = function()
            if Connection then pcall(function() Connection:Disconnect() end) end
            for _, d in next, Objects do
                pcall(function() d:Remove() end)
            end
        end,
    }
end

-- Prepass --------------------------------------------------------------

local function Prepass(Scope)
    -- Scripts that have not replicated yet would be missed.
    pcall(function()
        if not game:IsLoaded() then
            game.Loaded:Wait()
        end
    end)

    local Unique = GatherUniqueScripts(Scope)
    -- Start the largest requests first so the last dispatch is not the slowest.
    table.sort(Unique, function(a, b) return #a.Bytecode > #b.Bytecode end)
    local Total = #Unique
    if Config.Verbose then
        print(("[prepass] %d unique scripts"):format(Total))
    end
    if Total == 0 then return end

    local Ui = CreateProgressUI(Total)
    local Cached, Fetched, Failed, Completed, Dispatched = 0, 0, 0, 0, 0

    local PoolOk, PoolError = pcall(RunPool, Unique, function(Item)
        Dispatched += 1
        Ui:Update(Completed, Dispatched, Item.Name)

        local Key = CacheKeyFor(Item.Bytecode)
        if LookupCached(Key) then
            Cached += 1
        else
            local Ok, Body = DecompileViaAPI(Item.Bytecode)
            if Ok then
                StoreCached(Key, Body)
                Fetched += 1
            else
                Failed += 1
                if Config.Verbose then
                    warn(("[prepass] decompile failed for %s: %s"):format(Item.Name, OneLine(Body)))
                end
            end
        end

        Completed += 1
        Ui:Update(Completed, Dispatched, Item.Name)
    end)

    -- Always remove the overlay, even if the pool itself errored.
    Ui:Destroy()
    if not PoolOk then
        warn("[prepass] aborted: " .. tostring(PoolError))
    end

    if Config.Verbose then
        print(("[prepass] %d scripts: %d from cache, %d fetched, %d failed"):format(
            Total, Cached, Fetched, Failed))
    end
end

-- decompile() hook -----------------------------------------------------

local HookInstalled = false
local function InstallDecompileHook()
    if HookInstalled then return end
    HookInstalled = true

    local OldDecompile = getgenv().decompile
    -- Extra arguments (options, timeouts) are passed through to the original.
    getgenv().decompile = function(Scr, ...)
        local Ok, Bc = pcall(getscriptbytecode, Scr)
        if Ok and type(Bc) == "string" and Bc ~= "" then
            local Key = CacheKeyFor(Bc)
            local Hit = LookupCached(Key)
            if Hit then
                return Hit
            end

            if OldDecompile then
                return OldDecompile(Scr, ...)
            end

            local Good, Body = DecompileViaAPI(Bc)
            if Good then
                StoreCached(Key, Body)
                return Body
            end
            return "-- decompile failed: " .. OneLine(Body)
        end

        if OldDecompile then
            return OldDecompile(Scr, ...)
        end
        return "-- could not read script bytecode"
    end
end

-- Entry point ----------------------------------------------------------

local function FetchText(Url)
    local Ok, Body = pcall(game.HttpGet, game, Url, true)
    if Ok and type(Body) == "string" and Body ~= "" then
        return Body
    end
    -- Not every executor implements game:HttpGet; request() is already required above.
    local ReqOk, Res = pcall(HttpRequest, { Url = Url, Method = "GET" })
    if ReqOk and type(Res) == "table" then
        local Status = Res.StatusCode or Res.status_code
        local Text = Res.Body or Res.body
        if Status == 200 and type(Text) == "string" and Text ~= "" then
            return Text
        end
    end
    error(("could not download %s (%s)"):format(Url, OneLine(Ok and "empty response" or Body)), 0)
end

-- USSI treats option names as case-insensitive and accepts older aliases, so the
-- prepass has to read them the same way to know what the save will contain.
local function OptionValue(Options, ...)
    if type(Options) ~= "table" then
        return nil
    end
    local Wanted = {}
    for _, Name in next, { ... } do
        Wanted[Name:lower()] = true
    end
    for k, v in next, Options do
        if type(k) == "string" and Wanted[k:lower()] then
            return v
        end
    end
    return nil
end

local function ScopeFromOptions(Options, PrepassOptions)
    local Scope = {
        IncludeNil = OptionValue(Options, "NilInstances", "SaveNilInstances") == true,
        DecompileOff = OptionValue(Options, "Decompile", "DecompileScripts") == false
            or OptionValue(Options, "noscripts", "NullifyScripts") == true,
    }
    if PrepassOptions.IncludeNilInstances ~= nil then
        Scope.IncludeNil = PrepassOptions.IncludeNilInstances == true
    end
    return Scope
end

local function Positive(Value, Fallback)
    Value = tonumber(Value)
    if Value and Value > 0 then
        return Value
    end
    return Fallback
end

return function(Options, PrepassOptions)
    PrepassOptions = PrepassOptions or {}
    local Fresh: { [string]: any } = {}
    for k, v in next, DefaultConfig do
        Fresh[k] = v
    end
    for k, v in next, PrepassOptions do
        Fresh[k] = v
    end

    -- A zero or negative value would divide by zero or stall the pool forever.
    Fresh.RequestsPerMinute = Positive(Fresh.RequestsPerMinute, DefaultConfig.RequestsPerMinute)
    Fresh.MaxInFlight = math.floor(Positive(Fresh.MaxInFlight, DefaultConfig.MaxInFlight))
    Fresh.RequestTimeout = Positive(Fresh.RequestTimeout, DefaultConfig.RequestTimeout)
    Fresh.RetryDelay = Positive(Fresh.RetryDelay, DefaultConfig.RetryDelay)
    Fresh.MaxRetries = math.max(0, math.floor(tonumber(Fresh.MaxRetries) or DefaultConfig.MaxRetries))
    Config = Fresh

    -- Keys depend on DecompilerOptions, so drop keys from an earlier call.
    KeyByBytecode = {}
    OptionsTag = nil

    InstallDecompileHook()

    local Scope = ScopeFromOptions(Options, PrepassOptions)
    if PrepassOptions.SkipPrepass then
        -- Caller asked for no prepass.
    elseif Scope.DecompileOff then
        if Config.Verbose then
            print("[prepass] Decompile is disabled in the save options; skipping the prepass")
        end
    else
        Prepass(Scope)
    end

    if PrepassOptions.SkipSaveInstance then
        return
    end

    local RepoURL = PrepassOptions.UssiRepoURL or "https://raw.githubusercontent.com/RiseBlox/UltimateSaveInstance/main/"
    local ScriptName = PrepassOptions.UssiScript or "saveinstance"
    local Loader, LoadError = loadstring(FetchText(RepoURL .. ScriptName .. ".luau"), ScriptName)
    if not Loader then
        error(("could not compile %s: %s"):format(ScriptName, tostring(LoadError)), 0)
    end
    local ultimatesaveinstance = Loader()

    return ultimatesaveinstance(Options or {})
end
