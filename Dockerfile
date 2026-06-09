# Stage 1: Build the Go application
FROM golang:1.25-alpine AS builder

WORKDIR /app

# Copy the go.mod and go.sum files
COPY go.mod go.sum ./

# Download all dependencies
RUN go mod download

# Copy the source code
COPY . .

# Build the application statically
RUN CGO_ENABLED=0 GOOS=linux go build -o go-ticker .

# Stage 2: Create the final image
FROM alpine:latest

WORKDIR /app

# Install git, openssh-client, ca-certificates, and tzdata
# - git is needed for executing git commands in the app
# - openssh-client is needed for git to use SSH
# - ca-certificates is needed for HTTPS requests to the GitHub API
# - tzdata is needed for time.LoadLocation("Asia/Ho_Chi_Minh")
RUN apk add --no-cache git openssh-client ca-certificates tzdata

# Add GitHub to known_hosts to prevent SSH from prompting for confirmation
RUN mkdir -p -m 0700 ~/.ssh && ssh-keyscan github.com >> ~/.ssh/known_hosts

# Copy the SSH key from the host into the container
COPY id /root/.ssh/id_ed25519
RUN chmod 600 /root/.ssh/id_ed25519

# Copy the built binary from the builder stage
COPY --from=builder /app/go-ticker .

# Copy prediction_malware.json
COPY --from=builder /app/executions/prediction_malware.json ./executions/

# Command to run the executable
CMD ["./go-ticker"]
