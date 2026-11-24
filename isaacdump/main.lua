-- Isaac Dump: records what actually exists in the running game (REPENTOGON build) as JSON.
-- Console:   isaacdump        (run it inside a run; add "full" to also spawn+remove one of each entity type)
-- Output:    1) Direct file (when --luadebug / io is active): isaacdump.json
--            2) Mod save file:  Documents/My Games/Binding of Isaac Repentance+/data/isaacdump/save1.dat
--            3) log.txt lines between [ISAACDUMP-BEGIN] and [ISAACDUMP-END], each prefixed with [ISAACDUMP]

local mod = RegisterMod("Isaac Dump", 1)

local okp, P = pcall(include, "probes")
if not okp or type(P) ~= "table" then P = {} end
local PROBES = P.classes or {}
local SIGNATURES = P.signatures or {}
local ENUMS = P.enums or {}

local MAX_DEPTH = 5
local STD = {
    string = 1, math = 1, table = 1, os = 1, io = 1, debug = 1,
    coroutine = 1, utf8 = 1, package = 1, bit32 = 1
}

---------------------------------------------------------------- dynamic environment helpers
local function safe(f, ...)
    local ok, r = pcall(f, ...)
    if ok then return r end
    return nil
end

local function get_debug()
    local d = rawget(_G, "debug")
    if type(d) == "table" and type(d.getinfo) == "function" then return d end
    if type(debug) == "table" and type(debug.getinfo) == "function" then return debug end
    return nil
end

local function get_io()
    local o = rawget(_G, "io") or io
    if type(o) == "table" and type(o.open) == "function" then return o end
    return nil
end

local function get_os()
    local o = rawget(_G, "os") or os
    if type(o) == "table" then return o end
    return nil
end

local function get_package()
    local o = rawget(_G, "package") or package
    if type(o) == "table" then return o end
    return nil
end

---------------------------------------------------------------- JSON encoder (pretty, sorted keys, UTF-8 safe)
local ARR = {}
local function arr(t) return setmetatable(t, ARR) end

local function esc(s)
    s = tostring(s)
    s = s:gsub('\\', '\\\\')
    s = s:gsub('"', '\\"')
    s = s:gsub('\n', '\\n')
    s = s:gsub('\r', '\\r')
    s = s:gsub('\t', '\\t')
    -- Escape only ASCII control characters (0-31) and DEL (127); preserve all valid UTF-8 (>=128)
    s = s:gsub('[\0-\31\127]', function(c)
        return string.format("\\u%04x", c:byte())
    end)
    return '"' .. s .. '"'
end

local function num(n)
    if n ~= n or n == math.huge or n == -math.huge then return "null" end
    if math.type and math.type(n) == "integer" then return string.format("%d", n) end
    if n == math.floor(n) and math.abs(n) < 1e15 then return string.format("%d", n) end
    return string.format("%.17g", n)
end

local function sortedkeys(t)
    local ks = {}
    if type(t) ~= "table" then return ks end
    for k in pairs(t) do ks[#ks + 1] = k end
    table.sort(ks, function(a, b)
        local ta, tb = type(a), type(b)
        if ta ~= tb then return ta < tb end
        if ta == "number" or ta == "string" then return a < b end
        return tostring(a) < tostring(b)
    end)
    return ks
end

local function is_prim(v)
    local t = type(v)
    return t == "string" or t == "number" or t == "boolean"
end

local function enc(v, ind, compact)
    local t = type(v)
    if t == "nil" then return "null"
    elseif t == "boolean" then return v and "true" or "false"
    elseif t == "number" then return num(v)
    elseif t == "string" then return esc(v)
    elseif t ~= "table" then return esc("<" .. t .. ">") end

    local isarr = getmetatable(v) == ARR
    if not isarr and (v["$fn"] ~= nil or v["$ref"] ~= nil or v["$type"] ~= nil) then compact = true end
    local parts = {}
    local nl = compact and "" or "\n"
    local ind2 = compact and "" or (ind .. "  ")

    if isarr then
        if #v == 0 then return "[]" end
        local allp = #v <= 8
        for i = 1, #v do if not is_prim(v[i]) then allp = false break end end
        if allp then compact = true; nl = ""; ind2 = "" end
        for i = 1, #v do parts[i] = ind2 .. enc(v[i], ind2, compact) end
        return "[" .. nl .. table.concat(parts, compact and "," or ",\n") .. nl .. (compact and "" or ind) .. "]"
    end

    local ks = sortedkeys(v)
    if #ks == 0 then return "{}" end
    for i, k in ipairs(ks) do
        parts[i] = ind2 .. esc(k) .. (compact and ":" or ": ") .. enc(v[k], ind2, compact)
    end
    return "{" .. nl .. table.concat(parts, compact and "," or ",\n") .. nl .. (compact and "" or ind) .. "}"
end

---------------------------------------------------------------- reflection helpers
local function getmt(o)
    local dbg = get_debug()
    local m
    if dbg and dbg.getmetatable then
        local ok, r = pcall(dbg.getmetatable, o)       -- ignores __metatable protection
        if ok then m = r end
    end
    if m == nil then
        local ok, r = pcall(getmetatable, o)
        if ok then m = r end
    end
    return m
end

local function fninfo(f)
    local r = {}
    local dbg = get_debug()
    if dbg and dbg.getinfo then
        local ok, i = pcall(dbg.getinfo, f, "Su")
        if ok and type(i) == "table" then
            r.what = i.what
            r.nups = i.nups
            if i.what ~= "C" then
                r.src = i.short_src
                r.line = i.linedefined
                r.nparams = i.nparams
                r.vararg = i.isvararg
                if dbg.getlocal and i.nparams and i.nparams > 0 then
                    local names = {}
                    for n = 1, i.nparams do
                        local ok2, nm = pcall(dbg.getlocal, f, n)
                        names[#names + 1] = (ok2 and nm) or "?"
                    end
                    r.params = arr(names)
                end
            end
        end
    end
    return { ["$fn"] = r }
end

local function leaf(v)
    local t = type(v)
    if t == "function" then return fninfo(v) end
    if t == "number" or t == "boolean" then return v end
    if t == "string" then return #v > 200 and (v:sub(1, 200) .. "...") or v end
    return { ["$type"] = t }
end

local describe
local describe_mt
local upvalues_of

upvalues_of = function(f)
    local dbg = get_debug()
    if not (dbg and dbg.getupvalue and dbg.getinfo) then return nil end
    local ok, info = pcall(dbg.getinfo, f, "u")
    local n = (ok and type(info) == "table" and info.nups) or 0
    if n == 0 then return nil end
    local out = {}
    for i = 1, n do
        local ok2, name, val = pcall(dbg.getupvalue, f, i)
        if ok2 then
            local key = (name and name ~= "") and name or ("#" .. i)
            if type(val) == "table" or type(val) == "userdata" then
                out[key] = describe(val, 0, "upvalue." .. key, {}, 2)
            else
                out[key] = leaf(val)
            end
        end
    end
    return out
end

local function describe_index(tbl, level)
    local r = { members = {} }
    local ok, ks = pcall(sortedkeys, tbl)
    if not ok then r.error = tostring(ks); return r end
    for _, k in ipairs(ks) do
        local okv, v = pcall(rawget, tbl, k)
        if okv then r.members[tostring(k)] = leaf(v) end
    end
    local pmt = getmt(tbl)
    if pmt and level < 6 then r.parent = describe_mt(pmt, level + 1) end
    return r
end

local function unpack_prop_table(tbl)
    local out = {}
    local ok, ks = pcall(sortedkeys, tbl)
    if not ok then return out end
    for _, k in ipairs(ks) do
        local okv, v = pcall(rawget, tbl, k)
        if okv then
            local kn = tostring(k)
            if type(v) == "function" then
                out[kn] = fninfo(v)
            else
                out[kn] = leaf(v)
            end
        end
    end
    return out
end

describe_mt = function(mt, level)
    local r = { keys = {} }
    local ok, ks = pcall(sortedkeys, mt)
    if not ok then r.error = tostring(ks); return r end

    local methods_list = {}
    local propget_names = {}
    local propset_names = {}
    local const_names = {}

    for _, k in ipairs(ks) do
        local v = rawget(mt, k)
        local kn = tostring(k)
        if kn == "__index" and type(v) == "table" then
            r.index = describe_index(v, level)
        elseif kn == "__index" and type(v) == "function" then
            r.index_fn = fninfo(v)
            r.index_fn_upvalues = upvalues_of(v)
        elseif kn == "__newindex" and type(v) == "function" then
            r.newindex_fn = fninfo(v)
            r.newindex_fn_upvalues = upvalues_of(v)
        elseif kn == "__propget" and type(v) == "table" then
            local pmap = unpack_prop_table(v)
            r.keys["__propget"] = pmap
            for pk in pairs(pmap) do propget_names[#propget_names + 1] = pk end
            table.sort(propget_names)
        elseif kn == "__propset" and type(v) == "table" then
            local smap = unpack_prop_table(v)
            r.keys["__propset"] = smap
            for sk in pairs(smap) do propset_names[#propset_names + 1] = sk end
            table.sort(propset_names)
        elseif kn == "__const" and type(v) == "table" then
            local cmap = unpack_prop_table(v)
            r.keys["__const"] = cmap
            for ck in pairs(cmap) do const_names[#const_names + 1] = ck end
            table.sort(const_names)
        else
            if type(v) == "table" then
                if level < 2 then
                    r.keys[kn] = unpack_prop_table(v)
                else
                    r.keys[kn] = { ["$type"] = "table" }
                end
            else
                r.keys[kn] = leaf(v)
                if type(v) == "function" and not kn:match("^__") then
                    methods_list[#methods_list + 1] = kn
                end
            end
        end
    end

    if #propget_names > 0 then
        r.properties = arr(propget_names)
        local ro, rw = {}, {}
        local pset_lookup = {}
        for _, name in ipairs(propset_names) do pset_lookup[name] = true end
        for _, name in ipairs(propget_names) do
            if pset_lookup[name] then
                rw[#rw + 1] = name
            else
                ro[#ro + 1] = name
            end
        end
        r.read_only_properties = arr(ro)
        r.writable_properties = arr(rw)
    end
    if #const_names > 0 then
        r.constants = arr(const_names)
    end
    if #methods_list > 0 then
        table.sort(methods_list)
        r.methods = arr(methods_list)
    end

    return r
end

describe = function(v, depth, path, seen, limit)
    local t = type(v)
    if t == "table" then
        if seen[v] and seen[v] ~= path then return { ["$ref"] = seen[v] } end
        seen[v] = path
        if depth >= limit then return { ["$type"] = "table(depth limit)" } end
        local out = {}
        local ok, ks = pcall(sortedkeys, v)
        if not ok then return { ["$type"] = "table(unreadable)" } end
        for _, k in ipairs(ks) do
            local okv, x = pcall(rawget, v, k)
            if okv then
                local kn = tostring(k)
                out[kn] = describe(x, depth + 1, path .. "." .. kn, seen, limit)
                if (kn == "__index" or kn == "__newindex") and type(x) == "function" then
                    out[kn .. "$upvalues"] = upvalues_of(x)       -- getter/setter tables often live in the closure
                end
            end
        end
        return out
    elseif t == "userdata" then
        local mt = getmt(v)
        return { ["$userdata"] = mt and describe_mt(mt, 0) or { keys = {} } }
    end
    return leaf(v)
end

---------------------------------------------------------------- collecting objects to inspect
local function game() return Game() end

local FACTORIES = {
    Game = function() return Game() end,
    Room = function() return Game():GetRoom() end,
    Level = function() return Game():GetLevel() end,
    HUD = function() return Game():GetHUD() end,
    PlayerHUD = function() return Game():GetHUD():GetPlayerHUD(0) end,
    Seeds = function() return Game():GetSeeds() end,
    ItemPool = function() return Game():GetItemPool() end,
    EntityPlayer = function() return Isaac.GetPlayer(0) end,
    Sprite = function() return Isaac.GetPlayer(0):GetSprite() end,
    TemporaryEffects = function() return Isaac.GetPlayer(0):GetEffects() end,
    Weapon = function() return Isaac.GetPlayer(0):GetWeapon(1) end,
    MultiShotParams = function() return Isaac.GetPlayer(0):GetMultiShotParams(WeaponType.WEAPON_TEARS) end,
    RoomDescriptor = function() return Game():GetLevel():GetCurrentRoomDesc() end,
    RoomConfigRoom = function() return Game():GetLevel():GetCurrentRoomDesc().Data end,
    ItemConfig = function() return Isaac.GetItemConfig() end,
    ItemConfigItem = function() return Isaac.GetItemConfig():GetCollectible(1) end,
    ItemConfigCard = function() return Isaac.GetItemConfig():GetCard(1) end,
    ItemConfigPillEffect = function() return Isaac.GetItemConfig():GetPillEffect(0) end,
    CardConfigList = function() return Isaac.GetItemConfig():GetCards() end,
    CostumeConfigList = function() return Isaac.GetItemConfig():GetCostumes() end,
    EntityConfigEntity = function() return EntityConfig.GetEntity(10, 0, 0) end,
    EntityConfigPlayer = function() return EntityConfig.GetPlayer(0) end,
    PersistentGameData = function() return Isaac.GetPersistentGameData() end,
    MusicManager = function() return MusicManager() end,
    SFXManager = function() return SFXManager() end,
    RNG = function() return RNG() end,
    Vector = function() return Vector(0, 0) end,
    Color = function() return Color(1, 1, 1, 1) end,
    KColor = function() return KColor(1, 1, 1, 1) end,
    BitSet128 = function() return BitSet128(0, 0) end,
    Font = function() return Font() end,
    ProjectileParams = function() return ProjectileParams() end,
    TearParams = function() return TearParams() end,
    Options = function() return Options end,
    Minimap = function() return Minimap end,
    Console = function() return Console end,
    Ambush = function() return Game():GetAmbush() end,
    Camera = function() return Game():GetCamera() end,
    BossPoolManager = function() return BossPoolManager end,
    BossPool = function() return BossPoolManager and BossPoolManager.GetPool(1) end,
    Capsule = function() return Capsule and Capsule(Vector(0,0), Vector(0,0), 10) end,
    Beam = function() return Beam and Beam() end,
    ColorModifier = function() return ColorModifier and ColorModifier() end,
    ColorParams = function() return ColorParams and ColorParams() end,
    DestinationQuad = function() return DestinationQuad and DestinationQuad() end,
    BlendMode = function() return BlendMode and BlendMode() end,
    DailyChallenge = function() return DailyChallenge end,
    DailyChallengeParam = function() return DailyChallenge and DailyChallenge.GetChallengeParams() end,
}

local ENTITY_CONV = {
    ToPlayer = "EntityPlayer", ToNPC = "EntityNPC", ToPickup = "EntityPickup", ToTear = "EntityTear",
    ToFamiliar = "EntityFamiliar", ToBomb = "EntityBomb", ToLaser = "EntityLaser", ToKnife = "EntityKnife",
    ToProjectile = "EntityProjectile", ToEffect = "EntityEffect", ToSlot = "EntitySlot",
}
local GRID_CONV = {
    ToDoor = "GridEntityDoor", ToRock = "GridEntityRock", ToPit = "GridEntityPit", ToPoop = "GridEntityPoop",
    ToPressurePlate = "GridEntityPressurePlate", ToSpikes = "GridEntitySpikes", ToTNT = "GridEntityTNT",
    ToTeleporter = "GridEntityTeleporter", ToDecoration = "GridEntityDecoration", ToStairs = "GridEntityStairs",
    ToGravity = "GridEntityGravity",
}
-- spawned (and removed again) with "isaacdump full": type, variant, subtype
local SPAWNS = { {2,0,0}, {3,1,0}, {4,0,0}, {5,20,1}, {6,1,0}, {7,1,0}, {8,0,0}, {9,0,0}, {1000,1,0}, {18,0,0}, {10,0,0} }

local function add_entity_objects(objs, e)
    -- Distinct Entity handling: only set objs.Entity if it's NOT already an EntityPlayer
    local is_player = safe(function() return e:ToPlayer() ~= nil end)
    if not is_player and objs.Entity == nil then
        objs.Entity = e
    end
    for conv, label in pairs(ENTITY_CONV) do
        local f = safe(function() return e[conv] end)
        if type(f) == "function" then
            local o = safe(f, e)
            if o ~= nil and objs[label] == nil then objs[label] = o end
        end
    end
end

local function find_metatable_in_registry(reg, class_name)
    if not reg or type(reg) ~= "table" then return nil end
    if type(reg[class_name]) == "table" then return reg[class_name] end
    local candidates = {
        class_name,
        "class " .. class_name,
        "isaac." .. class_name,
        "REPENTOGON." .. class_name,
    }
    for _, name in ipairs(candidates) do
        if type(reg[name]) == "table" then return reg[name] end
    end
    for k, v in pairs(reg) do
        if type(k) == "string" and type(v) == "table" then
            if k == class_name or k:match("[^%w_]" .. class_name .. "$") or k:match("^" .. class_name .. "[^%w_]") then
                return v
            end
        end
    end
    return nil
end

local function collect_objects(full, reg)
    local objs, none, notes = {}, {}, {}
    for label, make in pairs(FACTORIES) do
        local ok, o = pcall(make)
        if ok and o ~= nil then objs[label] = o end
    end

    -- entities in the current room
    local ents = safe(function() return Isaac.GetRoomEntities() end)
    if type(ents) == "table" then
        for _, e in ipairs(ents) do add_entity_objects(objs, e) end
    end

    -- If base Entity is still unset, grab a non-player entity or spawn a temporary effect
    if objs.Entity == nil then
        if type(ents) == "table" then
            for _, e in ipairs(ents) do
                if safe(function() return e:ToPlayer() == nil end) then
                    objs.Entity = e
                    break
                end
            end
        end
        if objs.Entity == nil then
            local player = safe(function() return Isaac.GetPlayer(0) end)
            local pos = player and safe(function() return player.Position end) or Vector(0, 0)
            local dummy = safe(function()
                return Isaac.Spawn(EntityType.ENTITY_EFFECT, EffectVariant.HEART, 0, pos, Vector(0, 0), nil)
            end)
            if dummy then
                objs.Entity = dummy
                objs["$temp_entity"] = dummy
            end
        end
    end

    -- grid entities
    local room = safe(game)
    room = room and safe(function() return room:GetRoom() end)
    if room then
        local size = safe(function() return room:GetGridSize() end) or 0
        for i = 0, size - 1 do
            local ge = safe(function() return room:GetGridEntity(i) end)
            if ge ~= nil then
                objs.GridEntity = objs.GridEntity or ge
                for conv, label in pairs(GRID_CONV) do
                    local f = safe(function() return ge[conv] end)
                    if type(f) == "function" then
                        local o = safe(f, ge)
                        if o ~= nil and objs[label] == nil then objs[label] = o end
                    end
                end
            end
        end
    end

    if full then
        local player = safe(function() return Isaac.GetPlayer(0) end)
        local pos = player and safe(function() return player.Position end) or Vector(0, 0)
        local made = {}
        for _, s in ipairs(SPAWNS) do
            local e = safe(function() return Isaac.Spawn(s[1], s[2], s[3], pos, Vector(0, 0), nil) end)
            if e ~= nil then made[#made + 1] = e; add_entity_objects(objs, e) end
        end
        notes[#notes + 1] = "spawned " .. #made .. " temporary entities"
        objs["$spawned"] = made
    end

    return objs, none, notes
end

---------------------------------------------------------------- docs-name probes
local function try_index(o, name)
    if o == nil then return nil end
    local ok, v = pcall(function() return o[name] end)
    if ok then return v end
    return nil, tostring(v)
end

local function get_class_members_from_mt(mt)
    local members = {}
    local properties = {}
    local methods = {}
    local constants = {}
    if not mt or type(mt) ~= "table" then return members, properties, methods, constants end

    -- 1) __propget
    local propget = rawget(mt, "__propget")
    if type(propget) == "table" then
        for k in pairs(propget) do
            local kn = tostring(k)
            properties[kn] = true
            members[kn] = "property"
        end
    end

    -- 2) __propset
    local propset = rawget(mt, "__propset")
    if type(propset) == "table" then
        for k in pairs(propset) do
            local kn = tostring(k)
            if not members[kn] then
                properties[kn] = true
                members[kn] = "property(set_only)"
            end
        end
    end

    -- 3) __const
    local const_t = rawget(mt, "__const")
    if type(const_t) == "table" then
        for k, v in pairs(const_t) do
            local kn = tostring(k)
            constants[kn] = true
            members[kn] = "const(" .. type(v) .. ")"
        end
    end

    -- 4) mt keys
    for k, v in pairs(mt) do
        local kn = tostring(k)
        if not kn:match("^__") then
            if type(v) == "function" then
                methods[kn] = true
                members[kn] = "function"
            elseif not members[kn] then
                members[kn] = type(v)
            end
        end
    end

    -- 5) index table if present
    local idx = rawget(mt, "__index")
    if type(idx) == "table" then
        for k, v in pairs(idx) do
            local kn = tostring(k)
            if not kn:match("^__") and not members[kn] then
                if type(v) == "function" then
                    methods[kn] = true
                    members[kn] = "function"
                else
                    members[kn] = type(v)
                end
            end
        end
    end

    return members, properties, methods, constants
end

local function get_method_signature(cls, name, fn)
    -- Check known signatures from zip scripts
    local sig = SIGNATURES[cls .. ":" .. name] or SIGNATURES[cls .. "." .. name] or SIGNATURES[name]
    if sig then
        local p = sig.params or ""
        local r = sig.returns or ""
        if r ~= "" and r ~= "unknown" then
            return "function (" .. p .. ") -> " .. r
        elseif p ~= "" then
            return "function (" .. p .. ")"
        end
    end

    -- If it's a Lua function, inspect signature via debug library safely without invoking it
    if type(fn) == "function" then
        local dbg = get_debug()
        if dbg and dbg.getinfo then
            local ok, info = pcall(dbg.getinfo, fn, "Su")
            if ok and type(info) == "table" and info.what ~= "C" then
                local names = {}
                local nparams = info.nparams or 0
                if dbg.getlocal and nparams > 0 then
                    for n = 1, nparams do
                        local ok2, nm = pcall(dbg.getlocal, fn, n)
                        names[#names + 1] = (ok2 and nm) or ("arg" .. n)
                    end
                end
                if info.isvararg then names[#names + 1] = "..." end
                return "function (" .. table.concat(names, ", ") .. ")"
            end
        end
    end

    return "function"
end

local function run_probes(objs, reg)
    local out, noinst = {}, {}
    local classes = sortedkeys(PROBES)
    for _, cls in ipairs(classes) do
        local names = PROBES[cls]
        local inst = objs[cls]
        local glob = (cls == "GlobalFunctions") and _G or rawget(_G, cls)
        local mt = inst and getmt(inst)
        if mt == nil and reg and type(reg) == "table" then
            mt = find_metatable_in_registry(reg, cls)
        end

        if inst == nil and glob == nil and mt == nil then
            noinst[#noinst + 1] = cls
        else
            local r = {
                instance = {},
                static = {},
                absent = {},
                errors = {},
                documented_and_present = {},
                documented_but_missing = {},
                present_but_undocumented = {},
                has_instance = inst ~= nil,
                has_static = glob ~= nil,
                has_metatable = mt ~= nil,
            }
            local real_members, real_props, real_methods, real_consts = get_class_members_from_mt(mt)
            local probed_set = {}
            local nerr = 0

            for _, name in ipairs(names) do
                probed_set[name] = true
                local found = false

                -- 1) Check instance or metatable
                local vi, ei = try_index(inst, name)
                if vi ~= nil then
                    local type_str = (type(vi) == "function") and get_method_signature(cls, name, vi) or type(vi)
                    r.instance[name] = type_str
                    found = true
                elseif real_props[name] then
                    -- Present in __propget / __propset even if inst[name] evaluates to nil on player
                    r.instance[name] = real_members[name] or "property"
                    found = true
                elseif real_methods[name] then
                    r.instance[name] = get_method_signature(cls, name, nil)
                    found = true
                elseif real_consts[name] then
                    r.instance[name] = real_members[name] or "constant"
                    found = true
                elseif inst ~= nil and ei == nil and vi == nil then
                    if real_members[name] then
                        r.instance[name] = real_members[name]
                        found = true
                    end
                end

                -- 2) Check global / static table
                local vg, eg = try_index(glob, name)
                if vg ~= nil then
                    local type_str = (type(vg) == "function") and get_method_signature(cls, name, vg) or type(vg)
                    r.static[name] = type_str
                    found = true
                end

                -- 3) Missing / Absent
                if found then
                    r.documented_and_present[name] = r.instance[name] or r.static[name]
                else
                    r.absent[#r.absent + 1] = name
                    r.documented_but_missing[#r.documented_but_missing + 1] = name
                    local e = ei or eg
                    if e and nerr < 15 then
                        nerr = nerr + 1
                        r.errors[name] = e:sub(1, 120)
                    end
                end
            end

            -- 4) Undocumented members present in-game
            local undoc = {}
            for mname in pairs(real_members) do
                if not probed_set[mname] then
                    undoc[#undoc + 1] = mname
                end
            end
            if type(glob) == "table" and cls ~= "GlobalFunctions" then
                for gname in pairs(glob) do
                    if type(gname) == "string" and not probed_set[gname] and not gname:match("^__") then
                        if not real_members[gname] then
                            undoc[#undoc + 1] = gname
                        end
                    end
                end
            end
            table.sort(undoc)
            r.present_but_undocumented = arr(undoc)
            r.absent = arr(r.absent)
            r.documented_but_missing = arr(r.documented_but_missing)

            out[cls] = r
        end
    end
    return out, noinst
end

---------------------------------------------------------------- main
local function run(full)
    local result = { format = "isaac-dump-1" }
    local dbg = get_debug()
    local io_lib = get_io()
    local os_lib = get_os()
    local pkg_lib = get_package()

    local meta = {
        lua = _VERSION,
        debug_available = dbg ~= nil,
        debug_type = type(rawget(_G, "debug") or debug),
        has_io = io_lib ~= nil,
        has_os = os_lib ~= nil,
        has_package = pkg_lib ~= nil,
        isaac_version = safe(function() return Isaac.GetVersion() end),
        repentogon_version = safe(function() return REPENTOGON.Version end),
        player_present = safe(function() return Isaac.GetPlayer(0) end) ~= nil,
        full_mode = full and true or false,
    }
    if dbg then
        local dk = {}
        for k in pairs(dbg) do dk[#dk + 1] = tostring(k) end
        table.sort(dk)
        meta.debug_functions = arr(dk)
    end
    result.meta = meta

    -- 1) every global (enums, namespaces, functions, instances)
    local globals, seen = {}, {}
    for _, k in ipairs(sortedkeys(_G)) do          -- claim each top-level table under its own name first
        local v = type(k) == "string" and k ~= "_G" and rawget(_G, k)
        if type(v) == "table" and not STD[k] and seen[v] == nil then seen[v] = k end
    end
    for _, k in ipairs(sortedkeys(_G)) do
        if type(k) == "string" and k ~= "_G" then
            local v = rawget(_G, k)
            if STD[k] and type(v) == "table" then
                local m = {}
                for kk, vv in pairs(v) do m[tostring(kk)] = type(vv) == "function" and "function" or type(vv) end
                globals[k] = { ["$std"] = m }
            else
                globals[k] = describe(v, 0, k, seen, MAX_DEPTH)
            end
        end
    end
    result.globals = globals

    -- 1c) cross-reference enums from scripts against live globals
    local enum_stats = {
        total_known_enums = 0,
        enums_in_game = 0,
        drift = {}
    }
    for ename, expected_keys in pairs(ENUMS) do
        enum_stats.total_known_enums = enum_stats.total_known_enums + 1
        local live = rawget(_G, ename)
        if type(live) == "table" then
            enum_stats.enums_in_game = enum_stats.enums_in_game + 1
            local live_set = {}
            for k in pairs(live) do if type(k) == "string" then live_set[k] = true end end
            local missing = {}
            for _, k in ipairs(expected_keys) do
                if not live_set[k] then missing[#missing + 1] = k end
            end
            local added = {}
            local exp_set = {}
            for _, k in ipairs(expected_keys) do exp_set[k] = true end
            for k in pairs(live_set) do
                if not exp_set[k] and not k:match("^__") then added[#added + 1] = k end
            end
            if #missing > 0 or #added > 0 then
                table.sort(missing)
                table.sort(added)
                enum_stats.drift[ename] = {
                    missing_from_game = arr(missing),
                    added_in_game = arr(added),
                }
            end
        end
    end
    result.enums_summary = enum_stats

    -- 1b) the Lua registry (where the game keeps its class metatables)
    local reg = nil
    if dbg and dbg.getregistry then
        local okr, r = pcall(dbg.getregistry)
        if okr and type(r) == "table" then
            reg = r
            local skip = { _LOADED = 1, _PRELOAD = 1, _CLIBS = 1, _G = 1 }
            local out, other = {}, 0
            local oks, ks = pcall(sortedkeys, reg)
            for _, k in ipairs(oks and ks or {}) do
                if type(k) == "string" and not skip[k] then
                    local okv, v = pcall(rawget, reg, k)
                    if okv then out[k] = describe(v, 0, "registry." .. k, seen, 3) end
                else
                    other = other + 1
                end
            end
            result.registry = out
            result.registry_other_keys = other
        end
    end

    -- 2) metatables / method tables of live objects
    local objs, _, notes = collect_objects(full, reg)
    local spawned = objs["$spawned"]; objs["$spawned"] = nil
    local temp_ent = objs["$temp_entity"]; objs["$temp_entity"] = nil

    local objects = {}
    for _, label in ipairs(sortedkeys(objs)) do
        local o = objs[label]
        local t = type(o)
        local entry = { lua_type = t }
        local mt = (t == "userdata" or t == "table") and getmt(o) or nil
        if mt then entry.metatable = describe_mt(mt, 0) end
        objects[label] = entry
    end

    -- Also add metatables discovered from registry for probed classes that had no instance
    if reg then
        for _, cls in ipairs(sortedkeys(PROBES)) do
            if objects[cls] == nil then
                local mt = find_metatable_in_registry(reg, cls)
                if mt then
                    objects[cls] = {
                        lua_type = "metatable (from registry)",
                        metatable = describe_mt(mt, 0),
                    }
                end
            end
        end
    end
    result.objects = objects

    -- 3) probe every documented member name against those objects & registry
    local probes, noinst = run_probes(objs, reg)
    result.probes = probes
    result.classes_without_instance = arr(noinst)
    result.notes = arr(notes)

    -- Cleanup spawned entities
    if spawned then for _, e in ipairs(spawned) do pcall(function() e:Remove() end) end end
    if temp_ent then pcall(function() temp_ent:Remove() end) end

    return result
end

local function write_file(filename, content)
    local io_lib = get_io()
    if io_lib and io_lib.open then
        local ok, f = pcall(io_lib.open, filename, "wb")
        if ok and f then
            local ok2 = pcall(function()
                f:write(content)
                f:close()
            end)
            if ok2 then return true end
        end
    end
    return false
end

local function emit(result)
    local json = enc(result, "", false)

    -- Direct file outputs if io library is available (fast, clean, no size limits)
    local files_written = {}
    if write_file("isaacdump.json", json) then
        files_written[#files_written + 1] = "isaacdump.json"
    end
    if write_file("mods/isaacdump/isaacdump.json", json) then
        files_written[#files_written + 1] = "mods/isaacdump/isaacdump.json"
    end

    local saved = "skipped (direct file written)"
    if #files_written > 0 then
        Isaac.DebugString("[ISAACDUMP] Complete dump (" .. #json .. " bytes) written directly to " .. table.concat(files_written, ", "))
    else
        -- Fallback when io is unavailable: save to mod save file and log.txt
        local ok, s = pcall(function() return mod:SaveData(json) end)
        saved = ok and tostring(s) or "error"
        Isaac.DebugString("[ISAACDUMP-BEGIN]")
        for line in json:gmatch("[^\n]+") do Isaac.DebugString("[ISAACDUMP] " .. line) end
        Isaac.DebugString("[ISAACDUMP-END]")
    end

    return json, saved, files_written
end

Console.RegisterCommand("isaacdump", "Dump what exists in this game build to JSON (direct file + save file + log.txt)",
    "isaacdump [full]  - run inside a run. 'full' also spawns and removes one of each entity type.",
    false, AutocompleteType.NONE)

mod:AddCallback(ModCallbacks.MC_EXECUTE_CMD, function(_, cmd, params)
    if cmd ~= "isaacdump" then return end
    local ok, res = pcall(run, params and params:find("full") ~= nil)
    if not ok then
        Isaac.DebugString("[ISAACDUMP] ERROR " .. tostring(res))
        return "isaacdump failed: " .. tostring(res)
    end
    local json, saved, files = emit(res)
    local n = 0
    for _ in pairs(res.globals) do n = n + 1 end
    local pc, absent, undoc_total = 0, 0, 0
    for _, r in pairs(res.probes) do
        pc = pc + 1
        absent = absent + #r.absent
        undoc_total = undoc_total + #r.present_but_undocumented
    end
    local file_status = #files > 0 and table.concat(files, ", ") or "none (io not available)"

    local summary = table.concat({
        "isaacdump done: " .. #json .. " bytes, " .. n .. " globals, " .. #res.notes .. " notes",
        "debug available: " .. tostring(res.meta.debug_available) .. " (type: " .. tostring(res.meta.debug_type) .. ")",
        "direct files saved: " .. file_status,
        "mod save file: " .. tostring(saved),
        "objects inspected: " .. (function() local c = 0 for _ in pairs(res.objects) do c = c + 1 end return c end)(),
        "classes probed: " .. pc .. " (absent: " .. absent .. ", undocumented in-game: " .. undoc_total .. ")",
        "classes without instance: " .. #res.classes_without_instance,
    }, "\n")
    print(summary)
    return summary
end)
