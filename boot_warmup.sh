#!/bin/bash
# Wait until the Ollama API server is fully ready
while ! curl -s http://localhost:11434/api/tags > /dev/null; do
  sleep 2
done

# Load the whiterabbit-cve model into memory and keep it permanently resident (keep_alive: -1)
curl -s http://localhost:11434/api/generate -d '{
  "model": "whiterabbit-cve",
  "keep_alive": -1
}' > /dev/null
