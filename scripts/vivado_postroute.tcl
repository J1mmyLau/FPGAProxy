# Closing the last few tens of ps of a routed checkpoint (vivado_explore.tcl's route.dcp): more post-route
# physical optimisation passes, then a re-route of what they changed; bitstream only if timing is met.
#   vivado -mode batch -source scripts/vivado_postroute.tcl -tclargs <route.dcp> <out dir>
# Prints "STEP <pass> WNS <ns>" and "RESULT <out dir> WNS <ns> WHS <ns>".
set dcp [lindex $argv 0]; set dir [lindex $argv 1]
file mkdir $dir
open_checkpoint $dcp
proc wns {} { return [get_property SLACK [get_timing_paths -max_paths 1 -nworst 1 -setup]] }
puts "STEP start WNS [wns]"
foreach round {1 2} {
  foreach d {AggressiveExplore AlternateReplication AggressiveFanoutOpt AddRetime Explore} {
    if {[wns] >= 0} break
    if {[catch {phys_opt_design -directive $d} e]} { puts "STEP $d failed: $e"; continue }
    puts "STEP $round $d WNS [wns]"
  }
  if {[wns] >= 0} break
  if {[catch {route_design -directive AggressiveExplore -tns_cleanup} e]} { route_design -directive AggressiveExplore }
  puts "STEP $round re-route WNS [wns]"
}
set wns [wns]
set whs [get_property SLACK [get_timing_paths -max_paths 1 -nworst 1 -hold]]
report_timing_summary -no_header -no_detailed_paths -file $dir/summary.rpt
puts "RESULT $dir WNS $wns WHS $whs"
write_checkpoint -force $dir/route.dcp
if {$wns >= 0 && $whs >= 0} {
  set_property CFGBVS VCCO [current_design]
  set_property CONFIG_VOLTAGE 3.3 [current_design]
  set_property BITSTREAM.CONFIG.SPI_BUSWIDTH 1 [current_design]
  set_property BITSTREAM.CONFIG.CONFIGRATE 33 [current_design]
  set_property BITSTREAM.GENERAL.COMPRESS TRUE [current_design]
  write_bitstream -force $dir/i9plus_router.bit
  write_cfgmem -force -format bin -interface spix1 -size 16 -loadbit "up 0x0 $dir/i9plus_router.bit" -file $dir/i9plus_router.bin
  report_timing_summary -datasheet -max_paths 10 -file $dir/timing.rpt
  report_utilization -file $dir/utilization.rpt
}
