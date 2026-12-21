PREFIX ?= /usr
MANDIR ?= $(PREFIX)/share/man/man1

.PHONY: install uninstall

install:
	install -d $(DESTDIR)$(MANDIR)
	install -m 644 rhel-stig-probe.1 $(DESTDIR)$(MANDIR)/rhel-stig-probe.1
	gzip -f $(DESTDIR)$(MANDIR)/rhel-stig-probe.1

uninstall:
	rm -f $(DESTDIR)$(MANDIR)/rhel-stig-probe.1.gz
