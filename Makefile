SERVICE_NAME ?= portal-tracker
INSTALL_DIR ?= /home/portal-tracker
SYSTEMD_DIR ?= /etc/systemd/system
PORT ?= 80

.PHONY: run test install uninstall

run:
	python3 server.py

test:
	python3 -m py_compile server.py
	python3 -B -m unittest test_server.py
	node test_watch.cjs

install:
	SERVICE_NAME=$(SERVICE_NAME) INSTALL_DIR=$(INSTALL_DIR) SYSTEMD_DIR=$(SYSTEMD_DIR) PORT=$(PORT) ./install

uninstall:
	SERVICE_NAME=$(SERVICE_NAME) INSTALL_DIR=$(INSTALL_DIR) SYSTEMD_DIR=$(SYSTEMD_DIR) ./uninstall
