# KMA IoT Safe — Makefile khung. Logic nằm trong scripts/.
.PHONY: help venv collect bpf agent build check capabilities syscalls deploy demo view

help:
	@echo "make venv     # tạo .venv và cài requirements-dev.txt"
	@echo "make collect  # scripts/collect-target.sh (cần guest đang chạy)"
	@echo "make bpf      # scripts/build-bpf.sh (cần target/<release>/vmlinux.btf khớp report)"
	@echo "make agent    # scripts/build-agent.sh (agent + helper static, build/metadata.json)"
	@echo "make build    # bpf + agent"
	@echo "make check    # scripts/test.sh host"
	@echo "make syscalls  # sinh target/<release>/syscalls.json từ header \$$KMA_KERNEL_SRC (quy tắc 17)"
	@echo "make deploy   # scripts/deploy-agent.sh (cài agent ngoài rootfs firmware)"
	@echo "make demo     # scripts/verify-demo.sh (nghiệm thu đầu-cuối Phase 0)"
	@echo "make view     # scripts/view-events.sh: xem event agent trong guest (VIEW_ARGS='--follow -- --abi arm-eabi')"
	@echo "make capabilities  # promote build/evidence/capabilities.json -> target/<release>/ (sau test target)"

venv: .venv/.installed

.venv/.installed: requirements-dev.txt
	python3 -m venv .venv
	.venv/bin/pip install -q -r requirements-dev.txt
	touch $@

collect:
	scripts/collect-target.sh

bpf:
	scripts/build-bpf.sh

agent:
	scripts/build-agent.sh

build: bpf agent

check:
	scripts/test.sh host

capabilities: venv
	.venv/bin/python scripts/py/capabilities.py promote

syscalls: venv
	scripts/gen-syscalls.sh

deploy:
	scripts/deploy-agent.sh

demo:
	scripts/verify-demo.sh

view: venv
	scripts/view-events.sh $(VIEW_ARGS)
