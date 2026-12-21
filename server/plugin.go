package main

import (
	"fmt"
	"strings"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin"
	"github.com/mattermost/mattermost/server/public/pluginapi"
)

type Plugin struct {
	plugin.MattermostPlugin
	client *pluginapi.Client
	botID  string
}

func (p *Plugin) OnActivate() error {
	p.client = pluginapi.NewClient(p.API, p.Driver)
	botID, err := p.client.Bot.EnsureBot(&model.Bot{
		Username:    "tesseract-bot",
		DisplayName: "Tesseract",
		Description: "Offline SQL injection pattern analysis, by SimoesCTT.",
	}, pluginapi.ProfileImagePath("assets/icon.png"))
	if err != nil {
		return fmt.Errorf("ensure bot: %w", err)
	}
	p.botID = botID
	return p.API.RegisterCommand(&model.Command{
		Trigger:          "tesseract",
		DisplayName:      "Tesseract",
		Description:      "Analyse pasted SQL / query strings for injection patterns (offline)",
		AutoComplete:     true,
		AutoCompleteDesc: "Analyse SQL offline: /tesseract analyze <sql>",
		AutoCompleteHint: "analyze <sql or query string> | help",
	})
}

const tesseractHelp = "#### Tesseract\n" +
	"- `/tesseract analyze <SQL or URL query string>` — offline injection-pattern analysis, findings in-channel.\n" +
	"- Nothing is fetched or executed; pasted URLs are treated as text.\n" +
	"- `/tesseract help` — this text."

func (p *Plugin) ExecuteCommand(_ *plugin.Context, args *model.CommandArgs) (*model.CommandResponse, *model.AppError) {
	rest := strings.TrimSpace(strings.TrimPrefix(args.Command, "/tesseract"))
	sub, payload, _ := strings.Cut(rest, " ")
	var input string
	switch strings.ToLower(sub) {
	case "", "help":
		return ephemeral(tesseractHelp), nil
	case "analyze", "analyse", "scan":
		input = stripCodeFence(payload)
	default:
		input = stripCodeFence(rest)
	}
	if input == "" {
		return ephemeral("Paste SQL or a query string after `/tesseract analyze`."), nil
	}
	if len(input) > maxCommandInput {
		return ephemeral("Input too large (32 KiB cap)."), nil
	}
	return inChannel(truncate(formatSQLReport(analyzeSQL(input)), 12000)), nil
}

func main() { plugin.ClientMain(&Plugin{}) }
