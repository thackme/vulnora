# Developing Vulnora on Windows

1. Install Go, Git, and optionally VS Code with the official Go extension.
2. Extract this folder and open it in VS Code or PowerShell.
3. Run `go version` and `git --version`.
4. Run `go test ./...`.
5. Run `go build -o vulnora.exe ./cmd/vulnora`.
6. Run `.\vulnora.exe list`.
7. For an authorized local test server, run `.\vulnora.exe scan -u http://127.0.0.1:8080 -output report.json`.

The sample PHP site under `lab/` can be hosted with PHP's built-in webserver using `php -S 127.0.0.1:8080 -t lab` if PHP is installed. Keep test sites local.

Before uploading to GitHub, replace `YOUR_USERNAME` in `go.mod` with your GitHub username, and in a PowerShell terminal run:

```powershell
git init
git branch -M main
git add .
git commit -m "Initialize Vulnora Go CLI"
git remote add origin https://github.com/YOUR_USERNAME/php-assessment.git
git push -u origin main
```

Create the private repository on GitHub first, without adding a README. GitHub authentication is required to push.
