package web

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
)

type Page struct {
	trusted []ed25519.PublicKey
	engine  *Engine
}

const errNoCopy = "no copy of the Index is open yet, so nothing was checked: open one first"

type reply struct {
	OK       bool     `json:"ok"`
	Index    *Index   `json:"index,omitempty"`
	Lockfile *File    `json:"lockfile,omitempty"`
	Package  *Package `json:"package,omitempty"`
	Recent   *Recent  `json:"recent,omitempty"`
	Error    string   `json:"error,omitempty"`
}

func NewPage(trusted []ed25519.PublicKey) *Page {
	return &Page{trusted: trusted}
}

func (p *Page) Open(data []byte) string {
	engine, err := Open(data, p.trusted)
	if err != nil {
		return Refuse(err.Error())
	}
	p.engine = engine
	index := engine.Index()
	return reply{OK: true, Index: &index}.json()
}

func (p *Page) Lockfile(name string, data []byte) string {
	if p.engine == nil {
		return Refuse(errNoCopy)
	}
	file := p.engine.Lockfile(name, data)
	return reply{OK: true, Lockfile: &file}.json()
}

func (p *Page) Package(ecosystem, name, version string) string {
	if p.engine == nil {
		return Refuse(errNoCopy)
	}
	pkg, err := p.engine.Package(ecosystem, name, version)
	if err != nil {
		return Refuse(err.Error())
	}
	return reply{OK: true, Package: &pkg}.json()
}

func (p *Page) Recent(incidents, days int) string {
	if p.engine == nil {
		return Refuse(errNoCopy)
	}
	recent, err := p.engine.Recent(incidents, days)
	if err != nil {
		return Refuse(err.Error())
	}
	return reply{OK: true, Recent: &recent}.json()
}

func Refuse(why string) string {
	return reply{Error: why}.json()
}

func Call(call func() string) (answer string) {
	defer func() {
		if r := recover(); r != nil {
			answer = Refuse(fmt.Sprintf("nothing was checked: Skim's engine failed while answering (%v)", r))
		}
	}()
	return call()
}

func (r reply) json() string {
	out, err := json.Marshal(r)
	if err != nil {
		return `{"ok":false,"error":"the answer could not be written, so nothing was checked"}`
	}
	return string(out)
}
