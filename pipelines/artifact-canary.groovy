import groovy.json.JsonSlurperClassic
import groovy.json.JsonOutput
import jenkins.model.Jenkins
@NonCPS
def trustedMetadata(String number) {
    if (!(number ==~ /[1-9][0-9]*/)) throw new IllegalArgumentException('Invalid trusted build number')
    def build = Jenkins.get().getItemByFullName('trusted-delivery').getBuildByNumber(number.toInteger())
    if (build == null || build.getResult() != hudson.model.Result.SUCCESS) throw new IllegalArgumentException('Successful trusted build required')
    return new JsonSlurperClassic().parseText(build.getArtifactManager().root().child('reports/release.json').open().getText('UTF-8'))
}
def release = trustedMetadata(params.TRUSTED_BUILD)
node('production') {
    deleteDir()
    writeFile file:'reports/release.json', text:JsonOutput.toJson(release)
    try {
        stage('Synthetic digest mismatch rejection') {
            sh 'python /opt/control/pipelines/work.py integrity --mismatch-canary'
        }
    } finally { archiveArtifacts artifacts:'reports/**', allowEmptyArchive:true }
}
