sbuild:
	go build -o ./subApps/bin/go ./subApps/go/main.go

run-go:
	./subApps/bin/go localhost:8080 
