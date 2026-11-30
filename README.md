# CobwebLLM v0

The goal is to be a cobweb, hence the name, for LLM and agent traffic. Personal data gets filtered and restored locally, automatically, without changing your existing configuration.

## Windows

Requires Go 1.22 or newer.

```
go build -o cobwebllm.exe .
.\cobwebllm.exe
```

Open http://127.0.0.1:8898

## Linux

```
./start.sh
```

Open http://127.0.0.1:8898

## Screenshots

Finds running AI apps and offers one-click onboarding:

![Landing with app detection](screenshots/landing.png)

Live demo: sensitive values become reversible tokens, the response is restored locally:

![Demo: filtering and restoration](screenshots/demo-filtering.png)

Every request is recorded as an EU AI Act event trace:

![EU AI Act trace](screenshots/agent-firewall.png)

## License

Apache-2.0
