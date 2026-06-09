package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"time"

	"github.com/google/go-github/github"
	"github.com/joho/godotenv"
	"golang.org/x/oauth2"
)

const (
	apiURL      = "https://malware-list.aikido.dev/malware_predictions.json"
	localFile   = "executions/prediction_malware.json"
	pkgJSONFile = "package.json"
)

var githubUsername string
var githubRepo string
var githubToken string

func main() {
	env := godotenv.Load()
	if env != nil {
		log.Printf("Lỗi loading env: %v", env)
		return
	}
	githubUsername = os.Getenv("GITHUB_USERNAME")
	githubRepo = os.Getenv("GITHUB_REPO")
	githubToken = os.Getenv("GITHUB_TOKEN")

	log.Println("Starting up server...")

	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()

	checkAndUpdate()

	for range ticker.C {
		checkAndUpdate()
	}
}

func checkAndUpdate() {
	log.Println("Checking API...")

	loc, err := time.LoadLocation("Asia/Ho_Chi_Minh")
	if err != nil {
		fmt.Println("Error loading location:", err)
		return
	}
	vietnamTime := time.Now().In(loc)

	newData, err := downloadFile(apiURL)
	if err != nil {
		log.Printf("Error downloading API: %v\n", err)
		return
	}

	currentData, err := os.ReadFile(localFile)
	if err != nil {
		log.Printf("File local chưa có (%v), tiến hành tạo mới dữ liệu...\n", err)
	} else if isSameHash(newData, currentData) {
		log.Println(vietnamTime, "No changes detected.")
		return
	}

	err = processUpdate(newData)
	if err != nil {
		log.Printf("Error during update process: %v\n", err)
	}
}

func processUpdate(newData []byte) error {
	// Write new JSON file
	err := os.WriteFile(localFile, newData, 0644)
	if err != nil {
		return fmt.Errorf("error writing malware file: %w", err)
	}

	// Read and increase version in package.json
	pkgData, err := os.ReadFile(pkgJSONFile)
	if err != nil {
		return fmt.Errorf("error reading package.json: %w", err)
	}

	newPkgData, err := bumpPatchVersion(string(pkgData))
	if err != nil {
		return fmt.Errorf("error bumping version: %w", err)
	}

	err = os.WriteFile(pkgJSONFile, []byte(newPkgData), 0644)
	if err != nil {
		return fmt.Errorf("lỗi ghi package.json: %w", err)
	}

	return createGitCommitAndPR()
}

func downloadFile(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP status: %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func isSameHash(a, b []byte) bool {
	hashA := sha256.Sum256(a)
	hashB := sha256.Sum256(b)
	return hashA == hashB
}

func bumpPatchVersion(content string) (string, error) {
	re := regexp.MustCompile(`("version"\s*:\s*"\d+\.\d+\.)(\d+)(")`)
	matches := re.FindStringSubmatch(content)
	if len(matches) == 4 {
		patch, err := strconv.Atoi(matches[2])
		if err != nil {
			return "", err
		}

		newVersionStr := fmt.Sprintf("${1}%d${3}", patch+1)
		newContent := re.ReplaceAllString(content, newVersionStr)
		return newContent, nil
	}
	return "", fmt.Errorf("không tìm thấy trường version hợp lệ")
}

func createGitCommitAndPR() error {
	branchName := fmt.Sprintf("update-malware-%d", time.Now().Unix())

	commands := [][]string{
		{"git", "checkout", "-b", branchName},
		{"git", "add", localFile, pkgJSONFile},
		{"git", "commit", "-m", "chore: update malware predictions list & bump version"},
		{"git", "push", "origin", branchName},
	}

	for _, cmdArgs := range commands {
		cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("lỗi chạy lệnh %v: %w", cmdArgs, err)
		}
	}

	exec.Command("git", "checkout", "main").Run()

	return openPullRequest(branchName)
}

func openPullRequest(branchName string) error {
	ctx := context.Background()
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: githubToken})
	tc := oauth2.NewClient(ctx, ts)
	client := github.NewClient(tc)

	title := "Tự động cập nhật danh sách Malware"
	body := "Hệ thống phát hiện có thay đổi từ API `malware-list.aikido.dev`. Đã tự động cập nhật file `prediction_malware.json` và tăng version trong `package.json`."
	base := "main" // Nhánh gốc của repo bạn

	newPR := &github.NewPullRequest{
		Title: &title,
		Head:  &branchName,
		Base:  &base,
		Body:  &body,
	}

	pr, _, err := client.PullRequests.Create(ctx, githubUsername, githubRepo, newPR)
	if err != nil {
		return fmt.Errorf("lỗi tạo PR: %w", err)
	}

	log.Printf("Đã tạo Pull Request thành công: %s\n", pr.GetHTMLURL())
	return nil
}
