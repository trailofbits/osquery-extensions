# Stage only the files selected for this build. Reusing a build directory
# after disabling an extension must not carry it into the next ZIP.
cmake_minimum_required(VERSION 3.10)

set(stage "${CMAKE_CURRENT_BINARY_DIR}/zip-stage")
function(stageFile source name)
  configure_file("${source}" "${stage}/${name}" COPYONLY)
  set(entries ${entries} "${name}" PARENT_SCOPE)
endfunction()

foreach(binary IN LISTS group network_monitor)
  get_filename_component(name "${binary}" NAME)
  stageFile("${binary}" "${name}")
endforeach()

stageFile("${CMAKE_CURRENT_LIST_DIR}/LICENSE" LICENSE)
foreach(name LICENSE LICENSE-Apache-2.0 LICENSE-GPL-2.0)
  stageFile("${osquery}/${name}" "licenses/osquery/${name}")
endforeach()
stageFile("${osquery}/libraries/cmake/source/boost/src/LICENSE_1_0.txt"
          "licenses/boost/LICENSE_1_0.txt")

set(deps "${CMAKE_CURRENT_LIST_DIR}/opt_dependencies")
if(json11)
  stageFile("${deps}/json11/src/LICENSE.txt" "licenses/json11/LICENSE.txt")
endif()
if(network_monitor)
  stageFile("${deps}/pcap/src/LICENSE" "licenses/pcap/LICENSE")
  stageFile("${deps}/pcap/src/CREDITS" "licenses/pcap/CREDITS")
  stageFile("${deps}/Pcap++/src/LICENSE" "licenses/Pcap++/LICENSE")
  stageFile("${deps}/Pcap++/src/3rdParty/LightPcapNg/LightPcapNg/LICENSE.txt"
            "licenses/LightPcapNg/LICENSE.txt")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E tar cf "${archive}" --format=zip -- ${entries}
  WORKING_DIRECTORY "${stage}"
  RESULT_VARIABLE status
)
if(NOT status EQUAL 0)
  message(FATAL_ERROR "Could not create ${archive}")
endif()
