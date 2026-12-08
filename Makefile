PREFIX ?= $(HOME)/.local
BIN    := $(PREFIX)/bin/sc-agent
LABEL  := local.sc-agent
PLIST  := $(HOME)/Library/LaunchAgents/$(LABEL).plist
SOCK   := $(HOME)/.sc-agent/agent.sock
LOG    := $(HOME)/Library/Logs/sc-agent.log

# Recipes read these from the environment ("$$BIN"), so paths with spaces or shell, sed or XML
# special characters are passed through intact.
export BIN LABEL PLIST SOCK LOG

.PHONY: build test install uninstall load unload

build:
	swift build -c release

test:
	swift test

install: build
	set -e; \
	install -d "$$(dirname "$$BIN")"; \
	install -m 755 .build/release/sc-agent "$$BIN"; \
	mkdir -p "$$(dirname "$$LOG")" "$$(dirname "$$PLIST")"; \
	touch "$$LOG"; chmod 600 "$$LOG"; \
	tmp="$$PLIST.tmp"; rm -f "$$tmp"; \
	plutil -create xml1 "$$tmp"; \
	plutil -insert Label -string "$$LABEL" "$$tmp"; \
	plutil -insert ProgramArguments -array "$$tmp"; \
	for a in "$$BIN" run -a "$$SOCK"; do plutil -insert ProgramArguments -string "$$a" -append "$$tmp"; done; \
	plutil -insert RunAtLoad -bool YES "$$tmp"; \
	plutil -insert KeepAlive -bool YES "$$tmp"; \
	plutil -insert ProcessType -string Interactive "$$tmp"; \
	plutil -insert Umask -integer 63 "$$tmp"; \
	plutil -insert StandardErrorPath -string "$$LOG" "$$tmp"; \
	plutil -lint -s "$$tmp"; \
	mv "$$tmp" "$$PLIST"
	$(MAKE) load
	@echo
	@echo "Installed. Point ssh at it, e.g. in ~/.ssh/config:"
	@echo "  Host *"
	@echo "    IdentityAgent $(SOCK)"

load:
	-launchctl bootout gui/$$(id -u)/"$$LABEL" 2>/dev/null
	launchctl bootstrap gui/$$(id -u) "$$PLIST"

unload:
	-launchctl bootout gui/$$(id -u)/"$$LABEL"

uninstall: unload
	rm -f "$$PLIST" "$$BIN"
