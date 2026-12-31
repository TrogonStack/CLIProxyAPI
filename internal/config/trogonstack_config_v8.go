package config

// forkV8Paths maps the settings only this fork has to their V8 location.
var forkV8Paths = []configPath{
	{"quota-usage-check-interval", "routing.cooldown.quota-usage-check-interval"},
	{"codex-turn-costs", "observability.codex-turn-costs"},
}
