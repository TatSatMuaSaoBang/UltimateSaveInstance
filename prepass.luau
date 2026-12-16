assert(getscriptbytecode, "executor does not support getscriptbytecode")
assert(getgenv, "executor does not support getgenv")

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

-- Saver commit this loader was written against (RiseBlox/UltimateSaveInstance, main on 2026-12-16).
-- The saver still downloads its own src/UniversalMethodFinder.luau from main.
local SaverCommit = "950a710ea2bcc24a003a6c243422acd6534bb268"

local Config = {
    -- The v2 endpoint documents a limit of 500 requests per minute.
    RequestsPerMinute = 480,
    MaxInFlight = 30,
    RequestTimeout = 20,
    MaxRetries = 2, -- Extra attempts after a timeout, 429, 5xx or unusable body.
    ApiUrl  = "https://api.lua.expert/v1/decompile",
    DecompilerOptions = nil, -- Optional v2 options, merged by the server.
    IgnoreCache = false,
    CacheFolder = "usiprepass_cache",
    CacheExpirySeconds = 7 * 24 * 60 * 60,
    Verbose = true,
    -- true or a folder name: also write every gathered script as a .lua file.
    DumpScripts = false,
}

local DefaultConfig = {}
for k, v in next, Config do
    DefaultConfig[k] = v
end

local function Base64Encode(Data)
    if base64_encode then return base64_encode(Data) end
    local B = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    return ((Data:gsub(".", function(x)
        local R, Byte = "", x:byte()
        for i = 8, 1, -1 do
            R = R .. (Byte % 2 ^ i - Byte % 2 ^ (i - 1) > 0 and "1" or "0")
        end
        return R
    end) .. "0000"):gsub("%d%d%d?%d?%d?%d?", function(x)
        if #x < 6 then return "" end
        local C = 0
        for i = 1, 6 do
            C = C + (x:sub(i, i) == "1" and 2 ^ (6 - i) or 0)
        end
        return B:sub(C + 1, C + 1)
    end) .. ({ "", "==", "=" })[#Data % 3 + 1])
end

local WriteFile  = writefile  or write_file
local ReadFile   = readfile   or read_file
local DeleteFile = delfile    or del_file or remove_file
local MakeFolder = makefolder or make_folder

local TWO32 = 4294967296
local FnvPrimeA = 16777619
local FnvPrimeB = 16777259
local BitXor    = bit32 and bit32.bxor

local function Xor32(A, B)
    if BitXor then
        return BitXor(A, B)
    end
    return (A + B) % TWO32
end

local function Mul32(A, B)
    local AL, AH = A % 65536, math.floor(A / 65536)
    local BL, BH = B % 65536, math.floor(B / 65536)
    return (AL * BL + ((AH * BL + AL * BH) % 65536) * 65536) % TWO32
end

-- Two independent FNV-1a accumulators give a 64-bit key from one pass.
local function HashPairBytes(Data)
    local A, B = 2166136261, 84696351
    local Byte = string.byte
    local N = #Data
    local i = 1

    while i + 7 <= N do
        local b1, b2, b3, b4, b5, b6, b7, b8 = Byte(Data, i, i + 7)
        A = Mul32(Xor32(A, b1), FnvPrimeA)
        B = Mul32(Xor32(B, b1), FnvPrimeB)
        A = Mul32(Xor32(A, b2), FnvPrimeA)
        B = Mul32(Xor32(B, b2), FnvPrimeB)
        A = Mul32(Xor32(A, b3), FnvPrimeA)
        B = Mul32(Xor32(B, b3), FnvPrimeB)
        A = Mul32(Xor32(A, b4), FnvPrimeA)
        B = Mul32(Xor32(B, b4), FnvPrimeB)
        A = Mul32(Xor32(A, b5), FnvPrimeA)
        B = Mul32(Xor32(B, b5), FnvPrimeB)
        A = Mul32(Xor32(A, b6), FnvPrimeA)
        B = Mul32(Xor32(B, b6), FnvPrimeB)
        A = Mul32(Xor32(A, b7), FnvPrimeA)
        B = Mul32(Xor32(B, b7), FnvPrimeB)
        A = Mul32(Xor32(A, b8), FnvPrimeA)
        B = Mul32(Xor32(B, b8), FnvPrimeB)
        i += 8
    end

    while i <= N do
        local b = Byte(Data, i)
        A = Mul32(Xor32(A, b), FnvPrimeA)
        B = Mul32(Xor32(B, b), FnvPrimeB)
        i += 1
    end

    return A, B
end

-- buffer.readu32 folds four bytes per call, which removes most of the
-- per-byte interpreter overhead of the string.byte path.
local BufferLib = buffer
local UseBufferHash = type(BufferLib) == "table"
    and type(BufferLib.fromstring) == "function"
    and type(BufferLib.len) == "function"
    and type(BufferLib.readu32) == "function"
    and type(BufferLib.readu8) == "function"

local function HashPairWords(Data)
    local Buf = BufferLib.fromstring(Data)
    local N = BufferLib.len(Buf)
    local A, B = 2166136261, 84696351
    local i = 0

    while i + 15 < N do
        local w1 = BufferLib.readu32(Buf, i)
        local w2 = BufferLib.readu32(Buf, i + 4)
        local w3 = BufferLib.readu32(Buf, i + 8)
        local w4 = BufferLib.readu32(Buf, i + 12)
        A = Mul32(Xor32(A, w1), FnvPrimeA)
        B = Mul32(Xor32(B, w1), FnvPrimeB)
        A = Mul32(Xor32(A, w2), FnvPrimeA)
        B = Mul32(Xor32(B, w2), FnvPrimeB)
        A = Mul32(Xor32(A, w3), FnvPrimeA)
        B = Mul32(Xor32(B, w3), FnvPrimeB)
        A = Mul32(Xor32(A, w4), FnvPrimeA)
        B = Mul32(Xor32(B, w4), FnvPrimeB)
        i += 16
    end

    while i + 3 < N do
        local w = BufferLib.readu32(Buf, i)
        A = Mul32(Xor32(A, w), FnvPrimeA)
        B = Mul32(Xor32(B, w), FnvPrimeB)
        i += 4
    end

    while i < N do
        local b = BufferLib.readu8(Buf, i)
        A = Mul32(Xor32(A, b), FnvPrimeA)
        B = Mul32(Xor32(B, b), FnvPrimeB)
        i += 1
    end

    return A, B
end

local HashPair = HashPairBytes
if UseBufferHash then
    HashPair = HashPairWords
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

-- A 200 response can still carry an empty body, a proxy error page or a JSON
-- error object. Luau source cannot start with "<" or "{".
local function IsUsableSource(Body)
    if type(Body) ~= "string" then
        return false
    end
    if not Body:find("%S") then
        return false
    end
    if Body:match("^%s*[<{]") then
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
    local Source = Decoded and type(Entry) == "table" and Entry.source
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

local function CacheKey(Bytecode)
    local OptionsKey = HashString(OptionsSignature(Config.DecompilerOptions))
    return HashString(Bytecode) .. "-" .. OptionsKey:sub(1, 8)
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
    if Config.IgnoreCache then
        -- Still reuse what this session fetched.
        return MemoryCache[Key]
    end
    local Hit = MemoryCache[Key]
    if Hit then
        return Hit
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

-- os.clock() is a monotonic wall clock in Luau (QueryPerformanceCounter,
-- mach_absolute_time, CLOCK_MONOTONIC), despite the docs calling it CPU time.
local NextSlot = 0

-- Loops because a 429 can push NextSlot forward while a worker is waiting.
local BlockedUntil = 0

local function AcquireRateSlot()
    local MinGap = 60 / Config.RequestsPerMinute
    local Now = os.clock()
    local MySlot = math.max(NextSlot, BlockedUntil, Now)
    NextSlot = MySlot + MinGap
    while true do
        local Delay = math.max(MySlot, BlockedUntil) - os.clock()
        if Delay <= 0 then return end
        task.wait(Delay)
    end
end

local function RetryAfterSeconds(Response)
    local Headers = Response.Headers
    if type(Headers) ~= "table" then return nil end
    for Name, Value in next, Headers do
        if type(Name) == "string" and Name:lower() == "retry-after" then
            return tonumber(Value)
        end
    end
    return nil
end

-- Returns Ok, BodyOrReason, Retryable, RetryAfter.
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
        return false, tostring(Result.Res), true
    end
    local Response = Result.Res
    if type(Response) ~= "table" then
        return false, tostring(Response), true
    end
    local Status = Response.StatusCode
    if Status ~= 200 then
        local Retryable = Status == 429 or (type(Status) == "number" and Status >= 500)
        local Wait = Status == 429 and RetryAfterSeconds(Response) or nil
        return false, ("HTTP %s: %s"):format(tostring(Status), tostring(Response.Body)), Retryable, Wait
    end
    if not IsUsableSource(Response.Body) then
        return false, "unusable response body", true
    end
    return true, Response.Body
end

local function DecompileViaAPI(Bytecode)
    local EncodedOk, EncodedScript = pcall(Base64Encode, Bytecode)
    if not EncodedOk then
        return false, tostring(EncodedScript)
    end

    local RequestBody = { script = EncodedScript }
    if type(Config.DecompilerOptions) == "table" and next(Config.DecompilerOptions) then
        RequestBody.decompilerOptions = Config.DecompilerOptions
    end

    local BodyOk, Body = pcall(HttpService.JSONEncode, HttpService, RequestBody)
    if not BodyOk then
        return false, tostring(Body)
    end

    local Reason = "not attempted"
    for Attempt = 0, Config.MaxRetries do
        local Ok, Result, Retryable, RetryAfter = SendOnce(Body)
        if Ok then
            return true, Result
        end
        Reason = Result
        if not Retryable or Attempt == Config.MaxRetries then
            break
        end
        local Backoff = math.clamp(RetryAfter or 2 ^ Attempt, 1, 60)
        if Reason:sub(1, 8) == "HTTP 429" then
            -- The limit is shared, so every worker has to back off.
            BlockedUntil = math.max(BlockedUntil, os.clock() + Backoff)
        else
            task.wait(Backoff)
        end
    end
    return false, Reason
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

-- Same rule the saver uses: these have no bytecode on the client.
-- LocalScript inherits from Script, so it has to be tested first.
local function IsServerScript(o)
    if o:IsA("LocalScript") then
        return o.RunContext == Enum.RunContext.Server
    end
    return o:IsA("Script") and o.RunContext ~= Enum.RunContext.Client
end

local function IsWantedScript(o)
    return o:IsA("LuaSourceContainer")
        and o.ClassName ~= "CoreScript"
        and not IsCoreInstance(o)
        and not IsServerScript(o)
end

local function CallList(Fn)
    if not Fn then return {} end
    local Ok, List = pcall(Fn)
    if Ok and type(List) == "table" then
        return List
    end
    return {}
end

local function IsScript(o)
    return o:IsA("LuaSourceContainer")
end

-- Instances are kept as returned, without cloneref: the saver looks them up as
-- keys of SourceCache, and a cloneref'd copy is a different key.
-- With Targets only those trees are searched, otherwise the whole client.
local function GatherScripts(Targets)
    local Seen, Scripts, ServerScripts = {}, {}, 0

    local function Consider(o)
        if typeof(o) ~= "Instance" or Seen[o] then return end
        Seen[o] = true
        local Ok, Is = pcall(IsScript, o)
        if not (Ok and Is) then return end
        local ServerOk, Server = pcall(IsServerScript, o)
        if ServerOk and Server then
            ServerScripts += 1
            return
        end
        local WantedOk, Wanted = pcall(IsWantedScript, o)
        if WantedOk and Wanted then
            Scripts[#Scripts + 1] = o
        end
    end

    local function ConsiderTree(Root)
        if typeof(Root) ~= "Instance" then return end
        Consider(Root)
        local Ok, Descendants = pcall(function() return Root:GetDescendants() end)
        if Ok then
            for _, o in next, Descendants do
                Consider(o)
            end
        end
    end

    if Targets then
        for _, Target in next, Targets do
            ConsiderTree(Target)
        end
        return Scripts, ServerScripts
    end

    ConsiderTree(game)

    -- Nil-parented trees are outside game, so walk each one.
    for _, Root in next, CallList(getnilinstances) do
        ConsiderTree(Root)
    end

    for _, Source in next, { getscripts, getrunningscripts, getloadedmodules } do
        for _, o in next, CallList(Source) do
            Consider(o)
        end
    end

    return Scripts, ServerScripts
end

-- One entry per unique bytecode, holding every instance that shares it.
local function GroupByBytecode(Scripts)
    local ByBytecode, Groups, Unreadable = {}, {}, {}
    for _, o in next, Scripts do
        local Ok, Bc = pcall(getscriptbytecode, o)
        if Ok and type(Bc) == "string" and Bc ~= "" then
            local Group = ByBytecode[Bc]
            if not Group then
                Group = { Bytecode = Bc, Name = ResolveName(o), Instances = {} }
                ByBytecode[Bc] = Group
                Groups[#Groups + 1] = Group
            end
            Group.Instances[#Group.Instances + 1] = o
        else
            Unreadable[#Unreadable + 1] = ("%s (%s)"):format(
                ResolveName(o), Ok and "empty bytecode" or tostring(Bc))
        end
    end
    return Groups, Unreadable
end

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

    local function Destroy()
        if Connection then pcall(function() Connection:Disconnect() end) end
        for _, d in next, Objects do
            pcall(function() d:Remove() end)
        end
    end

    if not Ok then
        Destroy()
        return NoOpUi
    end

    return {
        Update = function(_, Done, Dispatched, ScriptName)
            State.Done = Done
            State.Dispatched = Dispatched
            if ScriptName then State.Name = ScriptName end
        end,
        Destroy = Destroy,
    }
end

-- The executor's own decompiler, captured once so that running this loader
-- again does not treat the previous hook as the original.
local function PrepassState()
    local Env = getgenv()
    if not Env.UsiPrepassState then
        Env.UsiPrepassState = { Original = Env.decompile }
    end
    return Env.UsiPrepassState
end

local function OriginalDecompiler()
    return PrepassState().Original
end

-- Returns { [Instance] = source } for the saver's SourceCache option, plus the
-- list of scripts it gathered.
local function Prepass(Targets)
    local Scripts, ServerScripts = GatherScripts(Targets)
    local Groups, Unreadable = GroupByBytecode(Scripts)
    -- Start the largest requests first so the last dispatch is not the slowest.
    table.sort(Groups, function(a, b) return #a.Bytecode > #b.Bytecode end)
    local Total = #Groups
    local SourceCache = {}
    if Config.Verbose then
        print(("[prepass] %d scripts, %d unique, %d without readable bytecode"):format(
            #Scripts, Total, #Unreadable))
        for i = 1, math.min(#Unreadable, 10) do
            warn("[prepass] unreadable: " .. Unreadable[i])
        end
        if ServerScripts > 0 then
            print(("[prepass] %d server scripts left out: the client never receives their code"):format(
                ServerScripts))
        end
    end
    if Total == 0 then return SourceCache, Scripts end

    local Ui = CreateProgressUI(Total)
    local Cached, Fetched, Failed, Completed, Dispatched = 0, 0, 0, 0, 0
    local HasExecutorDecompiler = OriginalDecompiler() ~= nil

    RunPool(Groups, function(Item)
        Dispatched += 1
        Ui:Update(Completed, Dispatched, Item.Name)

        local Key = CacheKeyFor(Item.Bytecode)
        local Source = LookupCached(Key)
        if Source then
            Cached += 1
        else
            local Ok, Body = DecompileViaAPI(Item.Bytecode)
            if Ok then
                Source = Body
                StoreCached(Key, Body)
                Fetched += 1
            else
                Failed += 1
                if Config.Verbose then
                    warn(("[prepass] decompile failed for %s: %s"):format(Item.Name, tostring(Body)))
                end
                -- With an executor decompiler, leave the script out so the saver
                -- calls the hook, which falls back to it.
                if not HasExecutorDecompiler then
                    Source = "-- decompile failed: " .. tostring(Body):gsub("%s+", " "):sub(1, 200)
                end
            end
        end

        if Source then
            for _, o in next, Item.Instances do
                SourceCache[o] = Source
            end
        end

        Completed += 1
        Ui:Update(Completed, Dispatched, Item.Name)
    end)

    Ui:Destroy()

    if Config.Verbose then
        print(("[prepass] %d unique: %d from cache, %d fetched, %d failed"):format(
            Total, Cached, Fetched, Failed))
    end
    return SourceCache, Scripts
end

local function DumpScripts(Scripts, SourceCache)
    local Folder = type(Config.DumpScripts) == "string" and Config.DumpScripts or "usiprepass_scripts"
    if not WriteFile then
        warn("[prepass] cannot dump scripts: the executor has no writefile")
        return
    end
    if MakeFolder then
        pcall(MakeFolder, Folder) -- Fails when the folder already exists.
    end

    local Used, Written = {}, 0
    for _, o in next, Scripts do
        local Source = SourceCache[o]
        if not Source then
            local Ok, Result = pcall(getgenv().decompile, o)
            Source = Ok and Result or ("-- decompile failed: " .. tostring(Result))
        end
        local Name = ResolveName(o):gsub('[<>:"/\\|%?%*%c]', "_"):sub(1, 150)
        local Lower = Name:lower()
        Used[Lower] = (Used[Lower] or 0) + 1
        if Used[Lower] > 1 then
            Name = ("%s (%d)"):format(Name, Used[Lower])
        end
        if pcall(WriteFile, Folder .. "/" .. Name .. ".lua", tostring(Source)) then
            Written += 1
        end
    end
    print(("[prepass] wrote %d of %d scripts to %s"):format(Written, #Scripts, Folder))
end

local function InstallDecompileHook()
    local OldDecompile = OriginalDecompiler()
    getgenv().decompile = function(Scr)
        local Ok, Bc = pcall(getscriptbytecode, Scr)
        if Ok and type(Bc) == "string" and Bc ~= "" then
            local Key = CacheKeyFor(Bc)
            local Hit = LookupCached(Key)
            if Hit then
                return Hit
            end

            if OldDecompile then
                return OldDecompile(Scr)
            end

            local Good, Body = DecompileViaAPI(Bc)
            if Good then
                StoreCached(Key, Body)
                return Body
            end
            local Reason = tostring(Body):gsub("%s+", " "):sub(1, 200)
            return "-- decompile failed: " .. Reason
        end

        if OldDecompile then
            return OldDecompile(Scr)
        end
        return "-- could not read script bytecode"
    end
end

-- Saver option names are case-insensitive.
local function ReadOption(Options, Wanted)
    if type(Options) ~= "table" then return nil end
    Wanted = Wanted:lower()
    for Key, Value in next, Options do
        if type(Key) == "string" and Key:lower() == Wanted then
            return Value
        end
    end
    return nil
end

local function IsDecompileDisabled(Options)
    return ReadOption(Options, "Decompile") == false
        or ReadOption(Options, "DecompileScripts") == false
        or ReadOption(Options, "noscripts") == true
        or ReadOption(Options, "NullifyScripts") == true
end

-- "ReplicatedStorage.Modules" or "game.Players.LocalPlayer.PlayerGui".
-- A name that itself contains a dot needs the Instance passed instead.
local function ResolvePath(Path)
    local Current = game
    local Index = 0
    for Segment in Path:gmatch("[^%.]+") do
        Index += 1
        if not (Index == 1 and Segment == "game") then
            local Child
            if Current.ClassName == "DataModel" then
                local Name = Segment == "workspace" and "Workspace" or Segment
                local Ok, Service = pcall(game.FindService, game, Name)
                Child = (Ok and Service) or Current:FindFirstChild(Name)
            elseif Current.ClassName == "Players" and Segment == "LocalPlayer" then
                Child = Current.LocalPlayer
            else
                Child = Current:FindFirstChild(Segment)
            end
            assert(Child, ("[prepass] target %q: cannot find %q"):format(Path, Segment))
            Current = Child
        end
    end
    return Current
end

-- Separates what to take from how to save it. Returns a saver option table and
-- the requested instances (none means a whole-place save).
local function SplitRequest(Options, Targets)
    local SaverOptions, Requested = {}, {}

    local function Request(Value)
        if type(Value) == "string" then
            Value = ResolvePath(Value)
        end
        assert(typeof(Value) == "Instance",
            "[prepass] a target must be an Instance or a path string, got " .. typeof(Value))
        if Value.ClassName ~= "DataModel" then
            Requested[#Requested + 1] = Value
        end
    end

    if typeof(Options) == "Instance" then
        Request(Options)
    elseif type(Options) == "string" then
        SaverOptions.FilePath = Options
    elseif type(Options) == "table" then
        for Key, Value in next, Options do
            if type(Key) == "number" then
                Request(Value)
            elseif type(Key) == "string" and Key:lower() == "object" then
                if Value then Request(Value) end
            else
                SaverOptions[Key] = Value
            end
        end
    end

    if Targets ~= nil then
        if type(Targets) ~= "table" then
            Targets = { Targets }
        end
        -- An empty list is a failed lookup, not a request for the whole place.
        assert(next(Targets), "[prepass] Targets is empty")
        for _, Value in next, Targets do
            Request(Value)
        end
    end

    return SaverOptions, Requested
end

-- A requested service stands for its children, so the model file does not hold
-- a second copy of a service. A target inside another target is dropped, because
-- the saver can move it out of its parent or write it twice.
local function NormalizeTargets(Requested, ExpandServices)
    local Expanded = {}
    for _, Target in next, Requested do
        local Parent = Target.Parent
        if ExpandServices and Parent and Parent.ClassName == "DataModel" then
            for _, Child in next, Target:GetChildren() do
                Expanded[#Expanded + 1] = Child
            end
        else
            Expanded[#Expanded + 1] = Target
        end
    end

    local Wanted = {}
    for _, o in next, Expanded do
        Wanted[o] = true
    end

    local Result, Added = {}, {}
    for _, o in next, Expanded do
        local Ancestor = o.Parent
        while Ancestor and not Wanted[Ancestor] do
            Ancestor = Ancestor.Parent
        end
        if not Ancestor and not Added[o] then
            Added[o] = true
            Result[#Result + 1] = o
        end
    end
    return Result
end

local function TouchesCharacter(Requested)
    local Players = game:GetService("Players")
    for _, Player in next, Players:GetPlayers() do
        local Character = Player.Character
        if Character then
            for _, Target in next, Requested do
                if Target == Character or Target:IsDescendantOf(Character) then
                    return true
                end
            end
        end
    end
    return false
end

local function SharedDefaults()
    return {
        -- In the saver, true means "ignore the flag and save the object anyway".
        -- false drops every Archivable = false object and everything under it.
        IgnoreNotArchivable = true,
        DecompileIgnore = {}, -- the saver skips TextChatService by default
        -- Has to outlast the hook's own retries.
        DecompileTimeout = (Config.RequestTimeout + 5) * (Config.MaxRetries + 1),
    }
end

local function PlaceDefaults()
    local Defaults = SharedDefaults()
    Defaults.NilInstances = true       -- objects and scripts parented to nil
    Defaults.IsolateLocalPlayer = true -- PlayerGui, Backpack, PlayerScripts
    return Defaults
end

local function ModelDefaults(Requested)
    local Defaults = SharedDefaults()
    -- Otherwise the saver drops PlayerGui, PlayerScripts and Player targets.
    Defaults.SaveNotCreatable = true
    -- Otherwise the saver skips player characters.
    if TouchesCharacter(Requested) then
        Defaults.SavePlayerCharacters = true
    end
    return Defaults
end

-- The saver files everything getnilinstances() returns directly under its
-- "Nil Instances" folder. If the executor also returns descendants, that pulls
-- them out of their models; if it returns in-game objects, it pulls them out of
-- the game tree. This passes on only the roots of nil trees.
local NilAnchor = "for _, instance in global_container.getnilinstances() do"
local NilReplacement = [==[local NilList = global_container.getnilinstances()
local NilSet = {}
for _, o in NilList do
    local class = ClassList[o.ClassName]
    if not (o:IsA("ServiceProvider") or class and class.Service) then
        NilSet[o] = true
    end
end
local NilRoots = {}
for _, o in NilList do
    if not o:IsDescendantOf(game) then
        local above = o.Parent
        while above and not NilSet[above] do
            above = above.Parent
        end
        if not above then
            table.insert(NilRoots, o)
        end
    end
end
for _, instance in NilRoots do]==]

local function PatchSaver(Code)
    local Start, Stop = Code:find(NilAnchor, 1, true)
    if not Start then
        warn("[prepass] this saver differs from the pinned commit: nil-instance fix not applied")
        return Code
    end
    return Code:sub(1, Start - 1) .. NilReplacement .. Code:sub(Stop + 1)
end

-- The saver keeps state in getgenv().USSI. A call that errored early leaves it
-- returning from every later call without a message, and its script cache keeps
-- failed and timed-out decompiles for the rest of the session.
local function ResetSaverState()
    local Ussi = getgenv().USSI
    if type(Ussi) == "table" then
        Ussi.Running = nil
        Ussi.SavedFiles = nil
        Ussi.ScriptCache = nil
    end
end

-- With streaming on, parts the client was never sent do not exist to be saved.
local function WarnIfStreaming()
    local Ok, Streaming = pcall(function() return workspace.StreamingEnabled end)
    if Ok and Streaming then
        warn("[prepass] StreamingEnabled is on: only what this client has received can be saved. "
            .. "Move through the areas you want before saving.")
    end
end

local function LoadSaver(PrepassOptions)
    local RepoURL = PrepassOptions.UssiRepoURL
        or ("https://raw.githubusercontent.com/RiseBlox/UltimateSaveInstance/" .. SaverCommit .. "/")
    local ScriptName = PrepassOptions.UssiScript or "saveinstance"

    local Code, LastError
    for Attempt = 1, 3 do
        local Ok, Result = pcall(game.HttpGet, game, RepoURL .. ScriptName .. ".luau", true)
        if Ok and IsUsableSource(Result) then
            Code = Result
            break
        end
        LastError = Result
        task.wait(Attempt)
    end
    assert(Code, "cannot download the saver: " .. tostring(LastError))

    local Chunk, CompileError = loadstring(PatchSaver(Code), ScriptName)
    assert(Chunk, "cannot compile the saver: " .. tostring(CompileError))
    return Chunk()
end

local function Run(Options, PrepassOptions)
    local Fresh = {}
    for k, v in next, DefaultConfig do
        Fresh[k] = v
    end
    for k, v in next, PrepassOptions do
        Fresh[k] = v
    end
    Config = Fresh

    -- Keys depend on DecompilerOptions, so drop keys from an earlier call.
    KeyByBytecode = {}
    MemoryCache = {}

    InstallDecompileHook()

    local SaverOptions, Requested = SplitRequest(Options, PrepassOptions.Targets)
    local Targets
    if #Requested > 0 then
        Targets = NormalizeTargets(Requested, ReadOption(SaverOptions, "IsModel") ~= false)
        assert(#Targets > 0, "[prepass] the requested targets have nothing in them")
        if Config.Verbose then
            for _, Target in next, Targets do
                print(("[prepass] taking %s (%s)"):format(ResolveName(Target), Target.ClassName))
            end
        end
    end

    WarnIfStreaming()

    local SourceCache = {}
    if not PrepassOptions.SkipPrepass and not IsDecompileDisabled(SaverOptions) then
        local Scripts
        SourceCache, Scripts = Prepass(Targets)
        if Config.DumpScripts then
            DumpScripts(Scripts, SourceCache)
        end
    elseif Config.DumpScripts then
        warn("[prepass] DumpScripts needs the prepass and decompiling, both left on")
    end

    if PrepassOptions.SkipSaveInstance then
        return SourceCache
    end

    local UserSources = ReadOption(SaverOptions, "SourceCache")
    if type(UserSources) == "table" then
        for o, Source in next, UserSources do
            SourceCache[o] = Source
        end
    end

    ResetSaverState()
    local ultimatesaveinstance = LoadSaver(PrepassOptions)

    -- The saver applies its arguments in order, so the caller's options override
    -- the defaults, and the last table overrides both.
    if not Targets then
        return ultimatesaveinstance(PlaceDefaults(), SaverOptions, { SourceCache = SourceCache })
    end

    return ultimatesaveinstance(ModelDefaults(Requested), SaverOptions, Targets, {
        SourceCache = SourceCache,
        mode = "invalidmode", -- save the listed instances and nothing else
        IsModel = ReadOption(SaverOptions, "IsModel"), -- the list turns this on
    })
end

return function(Options, PrepassOptions)
    -- Two saves at once would write over each other.
    local State = PrepassState()
    if State.Thread and coroutine.status(State.Thread) ~= "dead" then
        warn("[prepass] a save is already running")
        return
    end
    State.Thread = coroutine.running()
    local Results = table.pack(xpcall(Run, debug.traceback, Options, PrepassOptions or {}))
    State.Thread = nil
    if not Results[1] then
        error(Results[2], 0)
    end
    return table.unpack(Results, 2, Results.n)
end
