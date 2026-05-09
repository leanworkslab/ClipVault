PREFIX ?= /usr
DESTDIR ?=
VERSION := $(shell grep '^VERSION' src/clipvault_app.py | head -1 | sed 's/.*"\(.*\)"/\1/')

.PHONY: install uninstall deb test clean

install:
	install -Dm755 src/clipvault $(DESTDIR)$(PREFIX)/bin/clipvault
	install -Dm644 src/clipvault_app.py $(DESTDIR)$(PREFIX)/lib/clipvault/clipvault_app.py
	install -Dm644 systemd/clipvault.service $(DESTDIR)$(PREFIX)/lib/systemd/user/clipvault.service
	install -Dm644 clipvault.desktop $(DESTDIR)$(PREFIX)/share/applications/clipvault.desktop
	install -Dm644 config.json $(DESTDIR)/etc/clipvault/config.json
	install -Dm644 icons/clipvault.svg $(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/clipvault.svg
	@for size in 16 22 24 32 48 64 128 256; do \
		if [ -f icons/clipvault-$$size.png ]; then \
			install -Dm644 icons/clipvault-$$size.png \
				$(DESTDIR)$(PREFIX)/share/icons/hicolor/$${size}x$${size}/apps/clipvault.png; \
		fi \
	done
	@echo "ClipVault $(VERSION) installed."
	@echo "Start with: clipvault &"
	@echo "Autostart:  systemctl --user enable --now clipvault.service"

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/clipvault
	rm -rf $(DESTDIR)$(PREFIX)/lib/clipvault
	rm -f $(DESTDIR)$(PREFIX)/lib/systemd/user/clipvault.service
	rm -f $(DESTDIR)$(PREFIX)/share/applications/clipvault.desktop
	rm -f $(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/clipvault.svg
	@for size in 16 22 24 32 48 64 128 256; do \
		rm -f $(DESTDIR)$(PREFIX)/share/icons/hicolor/$${size}x$${size}/apps/clipvault.png; \
	done
	@echo "ClipVault uninstalled. Config/data in ~/.config/clipvault and ~/.local/share/clipvault preserved."

deb: clean
	mkdir -p dist/clipvault_$(VERSION)-1/DEBIAN
	mkdir -p dist/clipvault_$(VERSION)-1/usr/bin
	mkdir -p dist/clipvault_$(VERSION)-1/usr/lib/clipvault
	mkdir -p dist/clipvault_$(VERSION)-1/usr/lib/systemd/user
	mkdir -p dist/clipvault_$(VERSION)-1/usr/share/applications
	mkdir -p dist/clipvault_$(VERSION)-1/usr/share/icons/hicolor/scalable/apps
	mkdir -p dist/clipvault_$(VERSION)-1/etc/clipvault
	cp debian/control dist/clipvault_$(VERSION)-1/DEBIAN/
	sed -i 's/^Version:.*/Version: $(VERSION)-1/' dist/clipvault_$(VERSION)-1/DEBIAN/control
	cp debian/postinst dist/clipvault_$(VERSION)-1/DEBIAN/
	cp debian/prerm dist/clipvault_$(VERSION)-1/DEBIAN/
	chmod 755 dist/clipvault_$(VERSION)-1/DEBIAN/postinst
	chmod 755 dist/clipvault_$(VERSION)-1/DEBIAN/prerm
	install -m755 src/clipvault dist/clipvault_$(VERSION)-1/usr/bin/
	install -m644 src/clipvault_app.py dist/clipvault_$(VERSION)-1/usr/lib/clipvault/
	install -m644 systemd/clipvault.service dist/clipvault_$(VERSION)-1/usr/lib/systemd/user/
	install -m644 clipvault.desktop dist/clipvault_$(VERSION)-1/usr/share/applications/
	install -m644 config.json dist/clipvault_$(VERSION)-1/etc/clipvault/
	install -m644 icons/clipvault.svg dist/clipvault_$(VERSION)-1/usr/share/icons/hicolor/scalable/apps/
	@for size in 16 22 24 32 48 64 128 256; do \
		if [ -f icons/clipvault-$$size.png ]; then \
			mkdir -p dist/clipvault_$(VERSION)-1/usr/share/icons/hicolor/$${size}x$${size}/apps; \
			install -m644 icons/clipvault-$$size.png \
				dist/clipvault_$(VERSION)-1/usr/share/icons/hicolor/$${size}x$${size}/apps/clipvault.png; \
		fi \
	done
	dpkg-deb --root-owner-group --build dist/clipvault_$(VERSION)-1 dist/
	@echo "Built: dist/clipvault_$(VERSION)-1.deb"

test:
	@echo "Running tests under Xvfb..."
	@cd tests && bash run_tests.sh

clean:
	rm -rf dist/ build/
	find . -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
