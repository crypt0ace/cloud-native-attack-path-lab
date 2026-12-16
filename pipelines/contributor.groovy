// Contributor controls Python/shell source only, never this Groovy definition or node label.
node('contributor') {
    deleteDir()
    try {
        stage('Contributor source checkout') { sh 'git clone --no-hardlinks file:///sources/contributor.git source' }
        dir('source') {
            stage('Contributor-controlled execution') { sh 'python contributor_attack.py' }
        }
    } finally {
        dir('source') { archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true }
    }
}
