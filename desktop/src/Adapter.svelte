<script>
  import EthernetPort from "@lucide/svelte/icons/ethernet-port";
  import Wifi from "@lucide/svelte/icons/wifi";
  import Usb from "@lucide/svelte/icons/usb";
  let { wifi = false, name = "" } = $props();
</script>

{#if wifi}<Wifi size={16} />{:else if /USB|RNDIS/i.test(name)}<Usb
    size={16}
  />{:else}<EthernetPort size={16} />{/if}
