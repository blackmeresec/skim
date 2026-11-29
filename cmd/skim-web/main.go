//go:build js && wasm

package main

import (
	"fmt"
	"syscall/js"

	"blackmere.dev/skim/indexcopy"
	"blackmere.dev/skim/indexkeys"
	"blackmere.dev/skim/lockfile"
	"blackmere.dev/skim/web"
)

var (
	version = "0.0.0-dev"
	commit  = "unknown"
)

func main() {
	keys, keysErr := indexkeys.Trusted()
	page := web.NewPage(keys)
	uint8Array := js.Global().Get("Uint8Array")
	isBytes := func(v js.Value) bool { return v.InstanceOf(uint8Array) }
	isString := func(v js.Value) bool { return v.Type() == js.TypeString }

	api := js.Global().Get("Object").New()
	api.Set("version", version)
	api.Set("commit", commit)
	api.Set("open", call(func(args []js.Value) string {
		if keysErr != nil {
			return web.Refuse(keysErr.Error())
		}
		if len(args) != 1 || !isBytes(args[0]) {
			return web.Refuse("open takes one argument: the copy of the Index, as a Uint8Array")
		}
		if n := args[0].Length(); n > indexcopy.MaxFile {
			return web.Refuse(fmt.Sprintf("the copy of the Index is %d bytes, over the %d this program takes", n, indexcopy.MaxFile))
		}
		data, ok := bytesOf(args[0])
		if !ok {
			return web.Refuse("the copy of the Index could not be copied in whole")
		}
		return page.Open(data)
	}))
	api.Set("lockfile", call(func(args []js.Value) string {
		if len(args) != 2 || !isString(args[0]) || !isBytes(args[1]) {
			return web.Refuse("lockfile takes two arguments: the file's name, as a string, and its bytes, as a Uint8Array")
		}
		if args[1].Length() > lockfile.MaxFile {
			return web.Refuse(lockfile.ErrTooLarge.Error() + ", so nothing in it was checked")
		}
		data, ok := bytesOf(args[1])
		if !ok {
			return web.Refuse("the lockfile could not be copied in whole, so nothing in it was checked")
		}
		return page.Lockfile(args[0].String(), data)
	}))
	api.Set("package", call(func(args []js.Value) string {
		if len(args) != 3 || !isString(args[0]) || !isString(args[1]) || !isString(args[2]) {
			return web.Refuse("package takes three arguments, each a string: the ecosystem (\"npm\", \"pypi\" or \"\" for both), the name, and the version (or \"\")")
		}
		return page.Package(args[0].String(), args[1].String(), args[2].String())
	}))
	api.Set("recent", call(func(args []js.Value) string {
		if len(args) != 2 || args[0].Type() != js.TypeNumber || args[1].Type() != js.TypeNumber {
			return web.Refuse("recent takes two arguments, each a number: how many incidents, and how many days")
		}

		incidents, days := args[0].Float(), args[1].Float()
		if incidents != float64(int(incidents)) || days != float64(int(days)) {
			return web.Refuse("recent takes whole numbers: how many incidents, and how many days")
		}
		return page.Recent(int(incidents), int(days))
	}))
	js.Global().Set("blackmereSkim", api)

	select {}
}

func call(f func(args []js.Value) string) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) any {
		return web.Call(func() string { return f(args) })
	})
}

func bytesOf(v js.Value) (data []byte, ok bool) {
	data = make([]byte, v.Length())
	return data, js.CopyBytesToGo(data, v) == len(data)
}
