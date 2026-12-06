-- Closes a pane in the agents' session only if its state and screen still
-- match what the reaper observed, avoiding races with a new command or user
-- typing into the pane. Arguments (rex.args):
--   block          block ID
--   agent_session  label of the agents' session
--   expect         "exited" or "idle_shell"
--   screen_hash    expected screen fingerprint from inspect_session
local a = rex.args
local sid
each_block(function(s, _, b)
  if b.block_id == a.block then
    if s.label == a.agent_session then sid = s.session_id end
    return true
  end
end)
if sid == nil then return { closed = false } end

local p = rex.block.call(T, "process", { session_id = sid, block_id = a.block })
if p == nil then return { closed = false } end
local fmt = rex.block.call(T, "format",
  { session_id = sid, block_id = a.block, format = "text", trim = true, unwrap = true })
if fmt == nil then return { closed = false } end
local text = fmt.content or ""
if screen_hash(text) ~= a.screen_hash then
  return { closed = false }
end

local exited = p.last_exit ~= nil
local idle_shell = (not exited) and p.foreground ~= nil and shells[p.foreground.name] == true and not unfinished(text)
if a.expect == "exited" then
  if not exited then return { closed = false } end
elseif a.expect == "idle_shell" then
  if not idle_shell then return { closed = false } end
else
  return { closed = false }
end

local ok, err = rex.call("block.close", { session_id = sid, block_id = a.block })
if not ok then
  if not pane_exists(a.block) then return { closed = false } end
  error(err, 0)
end
return { closed = true }
