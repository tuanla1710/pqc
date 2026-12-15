*** Settings ***
Library    Process

*** Variables ***
${BIN}    ${CURDIR}/../../build/bin/qkd_example

*** Test Cases ***
Factory Gate T1-T42
    ${result}=    Run Process    ${BIN}
    Should Be Equal As Integers    ${result.rc}    0    ${result.stdout}\n${result.stderr}
    Should Contain    ${result.stdout}    PASS T1
    Should Contain    ${result.stdout}    PASS T42
    Should Not Contain    ${result.stdout}    FAIL
