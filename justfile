sbuild:
	go build -o ./subApps/bin/go ./subApps/go/main.go

run-go:
	./subApps/bin/go localhost:8080 

run-py:
	./subApps/python/.venv/bin/python ./subApps/python/main.py localhost:8081

run-node:
	npm --prefix subApps/node start -- 127.0.0.1:8082
