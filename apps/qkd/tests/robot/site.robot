*** Settings ***
Library    Process
Library    String

*** Variables ***
${BIN}    ${CURDIR}/../../build/bin/qkd_example

*** Test Cases ***
Site Six Nodes Fifteen Links
    ${result}=    Run Process    ${BIN}    site    timeout=180s
    Should Be Equal As Integers    ${result.rc}    0    ${result.stdout}\n${result.stderr}
    ${out}=    Strip String    ${result.stdout}
    Should Contain    ${out}    PASS site keys
    Should Not Contain    ${out}    FAIL
    Should Not Contain    ${result.stdout}    key_ID
    Should Not Contain    ${result.stderr}    key_ID
