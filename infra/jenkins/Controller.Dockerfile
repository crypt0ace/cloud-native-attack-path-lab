ARG JENKINS_IMAGE
FROM ${JENKINS_IMAGE}
COPY downloads/plugins/ /usr/share/jenkins/ref/plugins/
COPY init.groovy /usr/share/jenkins/ref/init.groovy.d/10-lab.groovy
COPY pipelines/ /opt/lab/pipelines/
ENV JAVA_OPTS="-Djenkins.install.runSetupWizard=false -Xms256m -Xmx768m"
