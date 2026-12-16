node('build') {
    deleteDir()
    try {
        stage('Synthetic scanner control') { sh 'python /opt/control/pipelines/work.py scanner-canary' }
    } finally {
        archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
    }
}
