package managesieve

import (
	"errors"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/sieve"
)

func (c *conn) dispatch(cmd parsedCommand) {
	switch cmd.name {
	case "CAPABILITY":
		c.cmdCapability(cmd.args)
	case "NOOP":
		c.cmdNoop(cmd.args)
	case "LOGOUT":
		c.cmdLogout(cmd.args)
	case "STARTTLS":
		c.cmdStartTLS(cmd.args)
	case "AUTHENTICATE":
		c.cmdAuthenticate(cmd.args)
	case "UNAUTHENTICATE":
		c.cmdUnauthenticate(cmd.args)
	default:
		c.dispatchAuthCommand(cmd)
	}
}

func (c *conn) dispatchAuthCommand(cmd parsedCommand) {
	if c.state != stateAuth {
		c.fail("", "Authentication required")
		return
	}
	switch cmd.name {
	case "HAVESPACE":
		c.cmdHaveSpace(cmd.args)
	case "PUTSCRIPT":
		c.cmdPutScript(cmd.args)
	case "LISTSCRIPTS":
		c.cmdListScripts(cmd.args)
	case "SETACTIVE":
		c.cmdSetActive(cmd.args)
	case "GETSCRIPT":
		c.cmdGetScript(cmd.args)
	case "DELETESCRIPT":
		c.cmdDeleteScript(cmd.args)
	case "RENAMESCRIPT":
		c.cmdRenameScript(cmd.args)
	case "CHECKSCRIPT":
		c.cmdCheckScript(cmd.args)
	default:
		c.fail("", "Unknown command")
	}
}

func (c *conn) cmdCapability(args []string) {
	if len(args) != 0 {
		c.fail("", "CAPABILITY takes no arguments")
		return
	}
	c.writeCapabilities(true)
}

func (c *conn) cmdNoop(args []string) {
	if len(args) == 0 {
		c.ok("", "Done")
		return
	}
	if len(args) == 1 {
		c.ok("TAG "+quoteMS(args[0]), "Done")
		return
	}
	c.fail("", "NOOP accepts at most one tag string")
}

func (c *conn) cmdLogout(args []string) {
	if len(args) != 0 {
		c.fail("", "LOGOUT takes no arguments")
		return
	}
	c.state = stateLogout
	c.ok("", "Logout complete")
}

func (c *conn) cmdHaveSpace(args []string) {
	if len(args) != 2 {
		c.fail("", "HAVESPACE requires script name and byte size")
		return
	}
	size, err := strconv.ParseInt(args[1], 10, 64)
	if err != nil || size < 0 {
		c.fail("", "Invalid size argument")
		return
	}
	settings := c.srv.liveSettings()
	if size > settings.MaxScriptBytes {
		c.fail("QUOTA/MAXSIZE", "Script size exceeds server quota")
		return
	}
	scripts, err := c.st.ListSieveScripts()
	if err != nil {
		c.fail("TRYLATER", "Cannot inspect stored scripts")
		return
	}
	if !scriptNamedExists(scripts, args[0]) && len(scripts) >= settings.MaxScripts {
		c.fail("QUOTA/MAXSCRIPTS", "Script count exceeds server quota")
		return
	}
	c.ok("", "Space available")
}

func scriptNamedExists(list []objectstore.SieveScript, name string) bool {
	for i := range list {
		if strings.EqualFold(list[i].Name, name) {
			return true
		}
	}
	return false
}

func (c *conn) cmdPutScript(args []string) {
	if len(args) != 2 {
		c.fail("", "PUTSCRIPT requires script name and content")
		return
	}
	name, src := args[0], args[1]
	settings := c.srv.liveSettings()
	if int64(len(src)) > settings.MaxScriptBytes {
		c.fail("QUOTA/MAXSIZE", "Script exceeds maximum size quota")
		return
	}
	parsed, err := sieve.Parse(src)
	if err != nil {
		c.fail("", err.Error())
		return
	}
	if _, err := c.st.PutSieveScript(name, src, settings.MaxScripts, settings.MaxScriptBytes); err != nil {
		c.mapStoreError(err, src, settings)
		return
	}
	c.okPutResult(parsed.Warnings)
}

func (c *conn) okPutResult(warnings []string) {
	if len(warnings) > 0 {
		c.ok("WARNINGS", strings.Join(warnings, "; "))
		return
	}
	c.ok("", "Script stored")
}

func (c *conn) cmdCheckScript(args []string) {
	if len(args) != 1 {
		c.fail("", "CHECKSCRIPT requires script content")
		return
	}
	settings := c.srv.liveSettings()
	if int64(len(args[0])) > settings.MaxScriptBytes {
		c.fail("QUOTA/MAXSIZE", "Script exceeds maximum size quota")
		return
	}
	parsed, err := sieve.Parse(args[0])
	if err != nil {
		c.fail("", err.Error())
		return
	}
	if len(parsed.Warnings) > 0 {
		c.ok("WARNINGS", strings.Join(parsed.Warnings, "; "))
		return
	}
	c.ok("", "Script is valid")
}

func (c *conn) cmdListScripts(args []string) {
	if len(args) != 0 {
		c.fail("", "LISTSCRIPTS takes no arguments")
		return
	}
	scripts, err := c.st.ListSieveScripts()
	if err != nil {
		c.fail("TRYLATER", "Cannot list scripts")
		return
	}
	for i := range scripts {
		line := quoteMS(scripts[i].Name)
		if scripts[i].IsActive {
			line += " ACTIVE"
		}
		writeMS(c.bw, &c.werr, line+"\r\n")
	}
	c.ok("", "List complete")
}

func (c *conn) cmdSetActive(args []string) {
	if len(args) != 1 {
		c.fail("", "SETACTIVE requires script name")
		return
	}
	if err := c.st.SetActiveSieveScript(args[0]); err != nil {
		c.mapStoreError(err, "", directory.SieveSettings{})
		return
	}
	c.ok("", "Active script updated")
}

func (c *conn) cmdGetScript(args []string) {
	if len(args) != 1 {
		c.fail("", "GETSCRIPT requires script name")
		return
	}
	sc, err := c.st.GetSieveScript(args[0])
	if err != nil {
		c.mapStoreError(err, "", directory.SieveSettings{})
		return
	}
	writeLiteralResponse(c.bw, &c.werr, sc.Script)
	c.ok("", "Script retrieved")
}

func (c *conn) cmdDeleteScript(args []string) {
	if len(args) != 1 {
		c.fail("", "DELETESCRIPT requires script name")
		return
	}
	if err := c.st.DeleteSieveScript(args[0]); err != nil {
		c.mapStoreError(err, "", directory.SieveSettings{})
		return
	}
	c.ok("", "Script deleted")
}

func (c *conn) cmdRenameScript(args []string) {
	if len(args) != 2 {
		c.fail("", "RENAMESCRIPT requires old and new names")
		return
	}
	if err := c.st.RenameSieveScript(args[0], args[1]); err != nil {
		c.mapStoreError(err, "", directory.SieveSettings{})
		return
	}
	c.ok("", "Script renamed")
}

func (c *conn) mapStoreError(err error, src string, settings directory.SieveSettings) {
	switch {
	case errors.Is(err, objectstore.ErrNotFound):
		c.fail("NONEXISTENT", "Script does not exist")
	case errors.Is(err, objectstore.ErrSieveScriptActive):
		c.fail("ACTIVE", "Cannot modify active script")
	case errors.Is(err, objectstore.ErrSieveAlreadyExist):
		c.fail("ALREADYEXISTS", "Target script already exists")
	case errors.Is(err, objectstore.ErrSieveQuota):
		if settings.MaxScriptBytes > 0 && int64(len(src)) > settings.MaxScriptBytes {
			c.fail("QUOTA/MAXSIZE", "Script exceeds maximum size quota")
			return
		}
		c.fail("QUOTA/MAXSCRIPTS", "Script count exceeds server quota")
	case errors.Is(err, objectstore.ErrInvalidSieveName):
		c.fail("", "Invalid script name")
	default:
		c.fail("TRYLATER", "Temporary store failure")
	}
}
