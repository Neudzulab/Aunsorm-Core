# Start services with local builds only
# One image at a time: parallel Rust release builds can exhaust RAM (prod VPS hang 2026-12-16).
$env:COMPOSE_PARALLEL_LIMIT = "1"
Write-Host "🚀 Starting Aunsorm microservices..." -ForegroundColor Green

# Use --build to ensure local images are used, not pulled from registry
docker-compose --env-file .env up --build -d

if ($LASTEXITCODE -eq 0) {
    Write-Host "✅ All services started successfully!" -ForegroundColor Green
    Write-Host "📊 Service status:" -ForegroundColor Cyan
    docker-compose ps
} else {
    Write-Host "❌ Failed to start some services" -ForegroundColor Red
}