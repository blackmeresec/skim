#!/bin/sh
set -eu
pip install requests==2.31.0 'flask>=2'
sudo pip3 install -r requirements.txt six==1.16.0
python3 -m pip install --index-url https://pypi.example.com/simple internal-tool==1.0.0
uv pip install idna==3.6 && uvx ruff@0.3.0 check . && uvx black@latest .
pipx install black==24.1.0; pipx run --spec cowsay==6.1 cowsay hello
npm install -g typescript@5.3.3 left-pad
npm i --registry=https://npm.example.com @company/pkg@2.0.0
npx -y create-vite@5.1.0 my-app --template react
npx prettier --write .
pnpm dlx degit@2.8.4 user/repo my-dir
yarn global add serve@14.2.1
bun add zod@3.22.4 && bunx cowsay@1.5.0 hi
deno add npm:chalk@5.3.0 jsr:@std/path
npm install github:user/repo ./local-pkg https://example.com/p.tgz
pip install "$PKG==$VER"
npm install "foo@$VERSION"
curl -fsSL https://unpkg.com/marked@11.1.1/marked.min.js -o marked.js
echo "npm install not-a-command@1.0.0" # one quoted word, printed, not run: not read
