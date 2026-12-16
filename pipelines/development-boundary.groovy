node('development') {
    deleteDir()
    try {
        stage('Development identity production denial') { sh 'python /opt/control/pipelines/work.py dev-denial' }
    } finally {
        archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
    }
}
