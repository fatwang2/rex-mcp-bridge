-- Shared by every script; the bridge puts it in front of each one.
local T = "com.superlogical.terminal"

local function must(r, err)
  if r == nil then error(err, 0) end
  return r
end

-- agent_session returns the ID of the session labeled label, creating it
-- when missing, and attaches the script to it so session calls act on it.
local function agent_session(label)
  local sid
  for _, s in ipairs(must(rex.call("session.list")).sessions or {}) do
    if s.label == label then sid = s.session_id end
  end
  if sid == nil then
    sid = must(rex.call("session.create", { label = label })).session_id
  end
  must(rex.session.attach{ session_id = sid })
  return sid
end

-- new_terminal opens a window running argv, or an interactive shell when
-- argv is nil, and returns the block ID. Unless keep_open, the window closes
-- when its program exits, as Rex's own windows do, except after a quick
-- failure, which Rex leaves open so the error can be read.
local function new_terminal(sid, label, argv, cwd, keep_open)
  local exit
  if keep_open then exit = { on_completion = false } end
  local w = must(rex.session.new_window{
    session_id   = sid,
    focus        = false,
    window_label = label,
    layout       = rex.layout.block{
      flavor  = "com.superlogical.terminal.shell",
      options = { command = argv, cwd = cwd, exit = exit },
    },
  })
  return w.block_ids[1]
end

local function process(sid, block)
  return must(rex.block.call(T, "process", { session_id = sid, block_id = block }))
end

local function screen(sid, block)
  return must(rex.block.call(T, "format",
    { session_id = sid, block_id = block, format = "text", trim = true, unwrap = true })).content
end

local shells = { sh = true, bash = true, zsh = true, dash = true, ksh = true, mksh = true, fish = true }

-- each_block calls fn(session, window, block) for every block in every
-- session, attaching to each session to read its layout. fn returns true to
-- stop. The script is left attached to the session where it stopped.
local function each_block(fn)
  for _, s in ipairs(must(rex.call("session.list")).sessions or {}) do
    if rex.session.attach{ session_id = s.session_id } then
      local v = rex.session.view{ session_id = s.session_id }
      for _, w in ipairs(v and v.windows or {}) do
        for _, l in ipairs(w.layers or {}) do
          for _, b in ipairs(l.blocks or {}) do
            if fn(s, w, b) then return end
          end
        end
      end
    end
  end
end

-- pane_exists reports whether block is in any session.
local function pane_exists(block)
  local found = false
  each_block(function(_, _, b)
    if b.block_id == block then
      found = true
      return true
    end
  end)
  return found
end

-- find_pane returns the ID of the session that holds block. Unless
-- allow_any, the block must be in the agents' session, labeled
-- agent_session; refused says why another pane is refused.
local function find_pane(block, agent_session, allow_any, refused)
  local sid, label
  each_block(function(s, _, b)
    if b.block_id == block then
      sid, label = s.session_id, s.label
      return true
    end
  end)
  if sid == nil then error("no pane " .. block .. " on this host; call list_panes", 0) end
  if not allow_any and label ~= agent_session then
    error("pane " .. block .. " is not in the \"" .. agent_session .. "\" session; " .. refused, 0)
  end
  return sid, label
end

-- Commands the bridge types into a shell print a start and an end marker;
-- see shell.lua. unfinished returns the ID of the last command on screen
-- whose end marker has not been printed, if there is one.
local function unfinished(text)
  local last
  for id in text:gmatch("__rmb_s(%x+)") do last = id end
  if last and not text:find("__rmb_e" .. last .. ":", 1, true) then return last end
end

-- screen_hash returns a compact fingerprint of a pane's text so the bridge
-- can tell whether anything changed on screen between sweeps.
local function screen_hash(text)
  local h1, h2 = 0, 0
  for i = 1, #text do
    local b = string.byte(text, i)
    h1 = (h1 * 131 + b) % 2147483647
    h2 = (h2 * 257 + b) % 2147483629
  end
  return string.format("%d:%d:%d", #text, h1, h2)
end
