-- Types a command into a shell that is waiting at its prompt, waits for it
-- to finish, and returns its output and exit status. The shell keeps its
-- state, such as the working directory and variables, between commands.
--
-- The command is wrapped in two markers the shell prints, so its output can
-- be cut from the screen and its exit status read. Each marker is printed
-- from separate pieces, so the command line the shell echoes never contains
-- it whole. Arguments (rex.args):
--   block          block ID of the shell
--   command        command line to run
--   id             unique marker ID
--   timeout        seconds to wait; 0 returns once the command is typed
--   agent_session  label of the agents' session
--   allow_any      true to allow shells outside the agents' session
local a = rex.args

local sid, session_label = find_pane(a.block, a.agent_session, a.allow_any,
  "typing into other panes needs interactive access")

local p = process(sid, a.block)
if p.last_exit then error("the program in pane " .. a.block .. " has exited", 0) end
local fg = p.foreground
if fg == nil or not shells[fg.name] then
  error("pane " .. a.block .. " is busy running " .. (fg and fg.name or "something") ..
    "; wait for it, use capture to see what it is doing, or interrupt to stop it", 0)
end
local shell_pid = fg.pid

-- A builtin such as read keeps the shell in the foreground, so also check
-- that the last command this bridge typed has printed its end marker.
if unfinished(screen(sid, a.block)) then
  error("pane " .. a.block .. " is busy: the last command run there has not finished; " ..
    "use capture to see what it is doing, or interrupt to stop it", 0)
end

local s1, s2 = "__rmb_s", "__rmb_e"
local start_mark = s1 .. a.id
local end_mark = s2 .. a.id .. ":"
-- The command goes inside a group that ends on its own line, so the shell
-- reads the whole input before running any of it: the end marker is never
-- left waiting as input for the command, and a trailing comment cannot hide
-- it. A leading space keeps the line out of history in shells set up for it.
local open, close, status = "{", "}", "\"$?\""
if fg.name == "fish" then open, close, status = "begin;", "end", "$status" end
local line = string.format(" printf '%%s%%s\\n' %s %s; %s %s\n%s; printf '%%s%%s:%%s\\n' %s %s %s\n",
  s1, a.id, open, a.command, close, s2, a.id, status)
must(rex.block.call(T, "write", { session_id = sid, block_id = a.block, data = line:gsub("\n", "\r") }))

-- Wait for the shell to come back to the foreground, then look for the end
-- marker on the screen. The command may end the shell, as exit does; Rex
-- then closes the pane.
local deadline = os.time() + (a.timeout or 0)
local text, code, closed
rex.sleep(0.1)
while true do
  local q, err = rex.block.call(T, "process", { session_id = sid, block_id = a.block })
  if q == nil then
    if pane_exists(a.block) then error(err, 0) end
    closed = true
    break
  end
  -- Rex leaves the pane open when the shell exits soon after it started.
  -- Close it when it belongs to the agents' session, once its screen is read.
  if q.last_exit then
    local out = screen(sid, a.block)
    local was_closed = false
    if session_label == a.agent_session then
      if rex.call("block.close", { session_id = sid, block_id = a.block }) then
        was_closed = true
      end
    end
    return { block = a.block, exited = true, exit_code = q.last_exit.exit_code, output = out, closed = was_closed }
  end
  if q.foreground and q.foreground.pid == shell_pid then
    text = screen(sid, a.block)
    local i = text:find(end_mark, 1, true)
    if i then
      code = tonumber(text:match("^(%d+)", i + #end_mark))
      break
    end
  end
  if os.time() >= deadline then break end
  rex.sleep(0.2)
end
if closed then
  return { block = a.block, exited = true, output = "", closed = true }
end
text = text or screen(sid, a.block)

-- Cut the output between the last start marker and the end marker.
local from = 1
local s = 1
while true do
  local i = text:find(start_mark .. "\n", s, true)
  if not i then break end
  from, s = i + #start_mark + 1, i + 1
end
local to = text:find(end_mark, from, true)
local output = text:sub(from, to and to - 1 or #text)
return { block = a.block, exited = code ~= nil, exit_code = code, output = output }
