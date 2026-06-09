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
	"golang.org/x/oauth2"
)

const (
	apiURL      = "https://malware-list.aikido.dev/malware_predictions.json"
	localFile   = "executions/prediction_malware.json"
	pkgJSONFile = "project-tea/package.json"
)

var githubUsername string
var githubRepo string
var githubToken string
var githubApproveToken string

func main() {
	// env := godotenv.Load()
	// if env != nil {
	// 	log.Printf("Lỗi loading env: %v", env)
	// 	return
	// }

	githubUsername = os.Getenv("GITHUB_USERNAME")
	githubRepo = os.Getenv("GITHUB_REPO")
	githubToken = os.Getenv("GITHUB_TOKEN")
	if githubToken == "" {
		githubToken = os.Getenv("GITHUB_PAT")
	}

	githubApproveToken = os.Getenv("GITHUB_APPROVE_TOKEN")

	// Dummy HTTP server to satisfy PaaS (Render, Heroku, Railway) health checks
	// This prevents the platform from killing and restarting the container every 90 seconds
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	go func() {
		http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("Worker is running!"))
		})
		log.Printf("Listening on port %s for health checks...\n", port)
		http.ListenAndServe(":"+port, nil)
	}()

	log.Println("Starting up worker...")

	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()

	checkAndUpdate()

	for range ticker.C {
		checkAndUpdate()
	}
}

func checkAndUpdate() {
	log.Println("Checking for changes...")

	newData, err := downloadFile(apiURL)
	if err != nil {
		log.Printf("Error downloading API: %v\n", err)
		return
	}

	currentData, err := getCurrentDataFromRepo()
	if err != nil {
		log.Printf("Không thể lấy file từ GitHub (%v), dùng file local fallback...\n", err)
		currentData, err = os.ReadFile(localFile)
		if err != nil {
			log.Printf("File local cũng chưa có (%v), tiến hành tạo mới...\n", err)
		}
	}

	if isSameHash(newData, currentData) {
		log.Println("No changes detected.")
		return
	}

	log.Println("Found changes on malware list")

	err = processUpdate(newData)
	if err != nil {
		log.Printf("Error during update process: %v\n", err)
	}
}

func processUpdate(newData []byte) error {
	if err := os.MkdirAll("executions", 0755); err != nil {
		return fmt.Errorf("error creating executions directory locally: %w", err)
	}

	err := os.WriteFile(localFile, newData, 0644)
	if err != nil {
		return fmt.Errorf("error writing malware file locally: %w", err)
	}

	tempDir := fmt.Sprintf("temp-repo-%d", time.Now().Unix())
	log.Printf("Cloning repository into %s...\n", tempDir)

	cloneCmd := exec.Command("git", "clone", "git@github.com:secret-tea/secret-tea.git", tempDir)
	cloneCmd.Stdout = os.Stdout
	cloneCmd.Stderr = os.Stderr
	if err := cloneCmd.Run(); err != nil {
		return fmt.Errorf("lỗi clone repo: %w", err)
	}
	defer os.RemoveAll(tempDir) // Dọn dẹp thư mục sau khi chạy xong

	// Đọc package.json từ repo vừa clone
	pkgPath := fmt.Sprintf("%s/%s", tempDir, pkgJSONFile)
	pkgData, err := os.ReadFile(pkgPath)
	if err != nil {
		return fmt.Errorf("error reading package.json from cloned repo: %w", err)
	}

	log.Println("Got project's latest package.json from cloned repo")

	newPkgData, err := bumpPatchVersion(string(pkgData))
	if err != nil {
		return fmt.Errorf("error bumping version: %w", err)
	}

	log.Println("Updated project version", newPkgData)

	// Ghi package.json mới vào cloned repo
	err = os.WriteFile(pkgPath, []byte(newPkgData), 0644)
	if err != nil {
		return fmt.Errorf("lỗi ghi package.json: %w", err)
	}

	// Đảm bảo thư mục executions tồn tại và ghi data mới vào cloned repo
	malwarePath := fmt.Sprintf("%s/%s", tempDir, localFile)
	if err := os.MkdirAll(fmt.Sprintf("%s/executions", tempDir), 0755); err != nil {
		return fmt.Errorf("lỗi tạo thư mục executions: %w", err)
	}
	err = os.WriteFile(malwarePath, newData, 0644)
	if err != nil {
		return fmt.Errorf("lỗi ghi malware file vào cloned repo: %w", err)
	}

	return createGitCommitAndPR(tempDir)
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

// Fetch the latest state directly from the GitHub repository instead of relying on local ephemeral storage
func getCurrentDataFromRepo() ([]byte, error) {
	ctx := context.Background()
	var client *github.Client

	if githubToken != "" {
		ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: githubToken})
		tc := oauth2.NewClient(ctx, ts)
		client = github.NewClient(tc)
	} else {
		client = github.NewClient(nil) // Unauthenticated fallback
	}

	fileContent, _, _, err := client.Repositories.GetContents(ctx, "secret-tea", "secret-tea", localFile, &github.RepositoryContentGetOptions{Ref: "main"})
	if err != nil {
		return nil, err
	}
	content, err := fileContent.GetContent()
	if err != nil {
		return nil, err
	}
	return []byte(content), nil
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

func createGitCommitAndPR(repoDir string) error {
	branchName := fmt.Sprintf("update-malware-%d", time.Now().Unix())

	commands := [][]string{
		{"git", "config", "user.name", "Go Ticker Bot"},
		{"git", "config", "user.email", "bot@go-ticker.local"},
		{"git", "checkout", "-b", branchName},
		{"git", "add", localFile, pkgJSONFile},
		{"git", "commit", "-m", "chore: update malware predictions list & bump version"},
		{"git", "push", "origin", branchName},
	}

	for _, cmdArgs := range commands {
		cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
		cmd.Dir = repoDir // Chỉ định chạy lệnh git trong thư mục clone
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("error running git commands %v: %w", cmdArgs, err)
		}
	}

	return openPullRequest(branchName)
}

func openPullRequest(branchName string) error {
	ctx := context.Background()
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: githubToken})
	tc := oauth2.NewClient(ctx, ts)
	client := github.NewClient(tc)

	title := "Malware list automatic update"
	body := "There is changes in `malware-list.aikido.dev`. Auto update `prediction_malware.json` and increase version in `project-tea/package.json`."
	base := "main"

	newPR := &github.NewPullRequest{
		Title: &title,
		Head:  &branchName,
		Base:  &base,
		Body:  &body,
	}

	pr, _, err := client.PullRequests.Create(ctx, "secret-tea", "secret-tea", newPR)
	if err != nil {
		return fmt.Errorf("lỗi tạo PR: %w", err)
	}

	log.Printf("Đã tạo Pull Request thành công: %s\n", pr.GetHTMLURL())

	// Approve the PR automatically using a secondary token
	if githubApproveToken != "" {
		approveTs := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: githubApproveToken})
		approveTc := oauth2.NewClient(ctx, approveTs)
		approveClient := github.NewClient(approveTc)

		reviewReq := &github.PullRequestReviewRequest{
			Event: github.String("APPROVE"),
		}
		_, _, err = approveClient.PullRequests.CreateReview(ctx, "secret-tea", "secret-tea", pr.GetNumber(), reviewReq)
		if err != nil {
			log.Printf("Lỗi khi tự động approve PR với GITHUB_APPROVE_TOKEN: %v\n", err)
		} else {
			log.Printf("Đã tự động Approve PR thành công: %s\n", pr.GetHTMLURL())
		}
	} else {
		log.Println("Bỏ qua auto-approve vì không có biến môi trường GITHUB_APPROVE_TOKEN. (GitHub không cho phép bạn dùng cùng 1 token để tạo và approve PR)")
	}

	// Auto-merge the PR into main
	mergeMsg := "Tự động merge danh sách Malware mới cập nhật"
	mergeOptions := &github.PullRequestOptions{
		MergeMethod: "squash", // Hoặc "merge", "rebase" tùy cấu hình repo của bạn
	}

	_, _, err = client.PullRequests.Merge(ctx, "secret-tea", "secret-tea", pr.GetNumber(), mergeMsg, mergeOptions)
	if err != nil {
		log.Printf("Lỗi khi tự động merge PR: %v\n", err)
	} else {
		log.Printf("Đã tự động Merge PR vào nhánh main thành công!\n")
	}

	return nil
}
