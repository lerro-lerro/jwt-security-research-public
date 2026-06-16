docker compose down 2>/dev/null || true

docker image rm jwt-crawler 2>/dev/null || true

docker build --no-cache -t jwt-crawler .

# Create per-worker log directories
mkdir -p logs/worker-{0..14}

# Start all 15 workers
docker compose up -d

sleep 20

# Follow combined logs from all workers
docker compose logs -f > "logs/execution_$(date +%Y-%m-%d).log" 2>&1 &

echo ""
echo "==========================================="
echo "  15 crawler workers started in parallel"
echo "==========================================="
echo ""
echo "Workers: jwt-crawler-0 through jwt-crawler-14"
echo "VNC ports: 6900-6914"
echo ""
echo "To view combined logs:"
echo "  docker compose logs -f"
echo ""
echo "To view a specific worker's logs:"
echo "  docker compose logs -f jwt-crawler-2"
echo ""
echo "To view only the last 100 lines:"
echo "  docker compose logs --tail 100"
echo ""
echo "To stop all workers:"
echo "  docker compose down"
