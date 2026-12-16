#!/bin/sh
set -eu
while [ ! -s /credentials/agent-secret ] || [ ! -s /credentials/agent.jar ]; do sleep 2; done
exec java -Xms32m -Xmx192m -jar /credentials/agent.jar -url http://cloud-native-lab-jenkins:8080/ -name "$AGENT_NAME" -secret @/credentials/agent-secret -webSocket -workDir /home/agent
