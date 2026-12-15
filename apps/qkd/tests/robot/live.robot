*** Settings ***
Library    Process
Library    String

*** Variables ***
${BIN}    ${CURDIR}/../../build/bin/qkd_example

*** Test Cases ***
Live Node KME And QKMS
    ${result}=    Run Process    ${BIN}    live
    Should Be Equal As Integers    ${result.rc}    0    ${result.stdout}\n${result.stderr}
    ${out}=    Strip String    ${result.stdout}
    Should Be Equal    ${out}    PASS live
