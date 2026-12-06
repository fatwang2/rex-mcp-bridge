-- Inspects terminal panes in the agents' session without creating the
-- session if it does not exist. Arguments (rex.args):
--   session  label of the agents' session
local a = rex.args
local panes = {}

for _, s in ipairs(must(rex.call("session.list")).sessions or {}) do
  if s.label == a.session and rex.session.attach{ session_id = s.session_id } then
    local v = rex.session.view{ session_id = s.session_id }
    for _, w in ipairs(v and v.windows or {}) do
      for _, l in ipairs(w.layers or {}) do
        for _, b in ipairs(l.blocks or {}) do
          local p = rex.block.call(T, "process", { session_id = s.session_id, block_id = b.block_id })
          if p ~= nil then
            local fmt = rex.block.call(T, "format",
              { session_id = s.session_id, block_id = b.block_id, format = "text", trim = true, unwrap = true })
            if fmt ~= nil then
              local text = fmt.content or ""
              local exited = p.last_exit ~= nil
              local fg = p.foreground and p.foreground.name or ""
              local idle_shell = (not exited) and p.foreground ~= nil and shells[fg] == true and not unfinished(text)
              table.insert(panes, {
                block_id     = b.block_id,
                window_label = w.label or "",
                exited       = exited,
                idle_shell   = idle_shell,
                foreground   = fg,
                screen_hash  = screen_hash(text),
              })
            end
          end
        end
      end
    end
  end
end

return { panes = panes }
