PREFIX ?= $(HOME)/.local
BIN    := $(PREFIX)/bin/sc-agent
LABEL  := local.sc-agent
PLIST  := $(HOME)/Library/LaunchAgents/$(LABEL).plist
SOCK   := $(HOME)/.sc-agent/agent.sock

.PHONY: build test install uninstall load unload

build:
	swift build -c release

test:
	swift test

install: build
	install -d $(PREFIX)/bin
	install -m 755 .build/release/sc-agent $(BIN)
	sed -e 's|@BIN@|$(BIN)|g' -e 's|@SOCK@|$(SOCK)|g' -e 's|@LABEL@|$(LABEL)|g' \
	    -e 's|@HOME@|$(HOME)|g' launchd/sc-agent.plist.in > $(PLIST)
	$(MAKE) load
	@echo
	@echo "Installed. Point ssh at it, e.g. in ~/.ssh/config:"
	@echo "  Host *"
	@echo "    IdentityAgent $(SOCK)"

load:
	-launchctl bootout gui/$$(id -u)/$(LABEL) 2>/dev/null
	launchctl bootstrap gui/$$(id -u) $(PLIST)

unload:
	-launchctl bootout gui/$$(id -u)/$(LABEL)

uninstall: unload
	rm -f $(PLIST) $(BIN)
