export MACOSX_DEPLOYMENT_TARGET := 13.0
export GOCACHE := $(CURDIR)/build/go-cache
SIGN_IDENTITY ?= Apple Development
# macOS 27 rejects an ad-hoc libkms-python under the hardened runtime. Set TEST_SIGN_IDENTITY="$(SIGN_IDENTITY)" there. The first launch of a newly signed helper is slow, so test warms it up.
TEST_SIGN_IDENTITY ?= -
# Prefer writing the Finder layout directly. Export the same choice to the
# packager so create-dmg never requests Automation permission in this mode.
DMG_NO_FINDER ?= $(if $(shell command -v uv 2>/dev/null),1,0)
export DMG_NO_FINDER
DMG_PYTHON := python3 -B
ifeq ($(DMG_NO_FINDER),1)
DMG_PYTHON := uv run --no-project --with ds-store==1.3.4 --with mac-alias==2.2.4 python3 -B
endif
.PHONY: build bump-patch dmg dmg-preview release release-dmg notarize provision generate check-generated test isolation ipc-test worker-test ui-test trino-test mcp-test

build:
	bash scripts/build.sh

bump-patch:
	python3 -B scripts/bump_version.py

dmg: build
	$(DMG_PYTHON) scripts/package_dmg.py

dmg-preview:
	$(DMG_PYTHON) scripts/package_dmg.py --preview

release: check-generated
	python3 -B scripts/release.py
	$(DMG_PYTHON) scripts/package_dmg.py --release

# Resume after a packaging failure without rebuilding or re-signing the app.
release-dmg:
	NOTARY_PROFILE= $(DMG_PYTHON) scripts/package_dmg.py --release

notarize:
	python3 -B scripts/package_dmg.py --notarize

provision:
	bash scripts/build.sh -allowProvisioningUpdates

generate:
	go run ./tools/protocolgen

check-generated:
	go run ./tools/protocolgen -check

test: check-generated
	mkdir -p build
	python3 -B -m unittest discover -b -s scripts -p 'test_*.py'
	bash scripts/build-python.sh build/test-python "$(TEST_SIGN_IDENTITY)"
	build/test-python/Helpers/kms-python </dev/null >/dev/null 2>&1 || true
	go test -race -count=1 ./...
	swiftc -module-cache-path build/ModuleCache -target "$$(uname -m)-apple-macos13.0" -parse-as-library -typecheck macos/Shared/*.swift macos/App/*.swift
	swiftc -module-cache-path build/ModuleCache -parse-as-library macos/Shared/*.swift macos/Daemon/{Audit,Service,ProtocolValidation,Proxies,Vault}.swift scripts/ProtocolFixtures.swift scripts/TestVault.swift scripts/ServiceTests.swift -o build/service-tests
	build/service-tests
	swiftc -module-cache-path build/ModuleCache -parse-as-library macos/Shared/*.swift macos/App/Manager.swift scripts/ManagerTests.swift -o build/manager-tests
	build/manager-tests
	swiftc -module-cache-path build/ModuleCache -parse-as-library macos/Shared/*.swift macos/App/{Manager,UpdateFeed,UpdateManifest,UpdateInstaller}.swift scripts/UpdateTests.swift -o build/update-tests
	build/update-tests

isolation:
	swiftc -module-cache-path build/ModuleCache scripts/Observer.swift -o build/observer-adhoc
	cp build/observer-adhoc build/observer-signed
	codesign --force --options runtime --sign "$(SIGN_IDENTITY)" --identifier dev.machms.probe.observer build/observer-signed
	python3 scripts/isolation.py build/MacKMS.app/Contents/Helpers/kmsd.app/Contents/MacOS/kmsd build/observer-adhoc build/observer-signed

ipc-test:
	python3 scripts/ipc_test.py

# Exercise the official Python driver without adding it to the bundled runtime.
TRINO_CLIENT_VERSION ?= 0.340.0
trino-test: check-generated
	TRINO_TEST_PYTHON=python uv run --isolated --no-project --with trino==$(TRINO_CLIENT_VERSION) go test -race -count=1 ./protocols/trino

worker-test: check-generated
	swiftc -module-cache-path build/ModuleCache -parse-as-library macos/Shared/*.swift macos/Daemon/{Audit,Service,ProtocolValidation,Proxies,Vault}.swift scripts/ProtocolFixtures.swift scripts/TestVault.swift scripts/HTTPIntegrationTests.swift scripts/WorkerTests.swift -o build/worker-tests
	python3 scripts/worker_test.py
	python3 scripts/preview_test.py

mcp-test: check-generated
	go test -race -count=1 -run '^TestMCP' .
	python3 -B scripts/mcp_test.py

ui-test:
	mkdir -p build
	swiftc -module-cache-path build/ModuleCache -target "$$(uname -m)-apple-macos13.0" -parse-as-library macos/Shared/*.swift macos/Daemon/ServiceMenu.swift $(filter-out macos/App/KMS.swift,$(wildcard macos/App/*.swift)) scripts/UILayoutTests.swift -o build/layout-tests
	build/layout-tests
