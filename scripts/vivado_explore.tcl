# Implementation from a synthesis checkpoint with one placement directive; bitstream only if timing is met.
#   vivado -mode batch -source scripts/vivado_explore.tcl -tclargs <i9plus_router_synth.dcp> <out dir> <place directive>
# At 107.5 MHz the slack is a few tens of ps and every directive lands elsewhere: run several in parallel
# (AltSpreadLogic_medium/high/low, SpreadLogic_high/medium, Explore, ExtraNetDelay_high,
# ExtraPostPlacementOpt) and keep one with WNS >= 0. Prints "RESULT <directive> WNS <ns> WHS <ns>".
set dcp [lindex $argv 0]; set dir [lindex $argv 1]; set pd [lindex $argv 2]
file mkdir $dir
open_checkpoint $dcp
opt_design -directive Explore
place_design -directive $pd
phys_opt_design -directive AggressiveExplore
route_design -directive AggressiveExplore
phys_opt_design -directive AggressiveExplore
set wns [get_property SLACK [get_timing_paths -max_paths 1 -nworst 1 -setup]]
set whs [get_property SLACK [get_timing_paths -max_paths 1 -nworst 1 -hold]]
report_timing_summary -no_header -no_detailed_paths -file $dir/summary.rpt
puts "RESULT $pd WNS $wns WHS $whs"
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
