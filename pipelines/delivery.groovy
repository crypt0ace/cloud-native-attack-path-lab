// This file is installed by the trusted controller image; never loaded from checkout.
node('build') {
    deleteDir()
    try {
        stage('01 Source checkout') { sh 'git clone --no-hardlinks file:///sources/approved.git source' }
        dir('source') {
            stage('02 Unit testing') { sh 'python /opt/control/pipelines/work.py unit' }
            stage('03 Static application security') { sh 'python /opt/control/pipelines/work.py semgrep' }
            stage('04 Secret scanning') { sh 'python /opt/control/pipelines/work.py gitleaks' }
            stage('05 Dependency scanning') { sh 'python /opt/control/pipelines/work.py dependencies' }
            stage('06 Container image building') { sh 'python /opt/control/pipelines/work.py build' }
            stage('07 Container image scanning') { sh 'python /opt/control/pipelines/work.py image-scan' }
            stage('08 SBOM generation') { sh 'python /opt/control/pipelines/work.py sbom' }
            stage('09 Image publication') { sh 'python /opt/control/pipelines/work.py publish' }
            stash name: 'release', includes: 'reports/release.json'
        }
    } finally {
        dir('source') { archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true, fingerprint: true }
    }
}
node('development') {
    deleteDir()
    unstash 'release'
    try {
        stage('10 Development deployment') { sh 'python /opt/control/pipelines/work.py deploy development' }
        stage('11 Integration testing') { sh 'python /opt/control/pipelines/work.py integration development' }
        stage('12 Artifact digest verification') { sh 'python /opt/control/pipelines/work.py integrity' }
    } finally {
        archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true, fingerprint: true
    }
}
