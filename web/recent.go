package web

import (
	"fmt"
	"slices"

	"blackmere.dev/skim/indexcopy"
)

const (
	MaxRecentIncidents = 500
	MaxRecentDays      = 366
)

type Recent struct {
	Incidents []Logged `json:"incidents"`

	Days []Day `json:"days"`
}

type Logged struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`

	Since   string   `json:"since"`
	Records []string `json:"records"`
	Title   string   `json:"title,omitempty"`
	Flagged *Flagged `json:"flagged"`
}

type Day struct {
	Day       string `json:"day"`
	Incidents int    `json:"incidents"`
}

func (e *Engine) Recent(incidents, days int) (Recent, error) {
	if incidents < 1 || incidents > MaxRecentIncidents {
		return Recent{}, fmt.Errorf("the log gives from 1 to %d incidents at once, not %d", MaxRecentIncidents, incidents)
	}
	if days < 1 || days > MaxRecentDays {
		return Recent{}, fmt.Errorf("the log counts from 1 to %d days at once, not %d", MaxRecentDays, days)
	}

	type logged struct {
		entry    *indexcopy.Entry
		incident indexcopy.Incident
	}
	byDay := map[string][]logged{}
	for _, entry := range e.copy.Entries() {
		for _, incident := range entry.History() {
			if incident.Since != "" {
				byDay[incident.Since] = append(byDay[incident.Since], logged{entry: entry, incident: incident})
			}
		}
	}

	newest := make([]string, 0, len(byDay))
	for day := range byDay {
		newest = append(newest, day)
	}
	slices.Sort(newest)
	slices.Reverse(newest)

	out := Recent{Incidents: []Logged{}, Days: []Day{}}
	for i, day := range newest {
		if i < days {
			out.Days = append(out.Days, Day{Day: day, Incidents: len(byDay[day])})
		}
		for _, l := range byDay[day] {
			if len(out.Incidents) == incidents {
				break
			}
			out.Incidents = append(out.Incidents, Logged{
				Ecosystem: l.entry.Ecosystem, Name: l.entry.Name, Since: l.incident.Since,
				Records: l.incident.Records, Title: l.incident.Title,
				Flagged: flaggedOf(l.incident.All, l.incident.Versions, l.incident.Ranges),
			})
		}
		if i+1 >= days && len(out.Incidents) == incidents {
			break
		}
	}
	return out, nil
}
