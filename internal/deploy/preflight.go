package deploy

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/mumbles27/PerfectImage/internal/proxmox"
)

// privRule is one privilege requirement. Any of the listed privileges
// satisfies it (PVE 9 replaced VM.Monitor with the VM.GuestAgent.* set).
type privRule struct {
	path  string
	any   []string
	why   string
	fatal bool
}

// preflight checks the deployment target before anything is created: the
// node is online, the storage, bridge and pool exist there, and the
// cluster's API token holds the privileges the deployment needs. Problems
// are collected and reported together, so a misconfigured target or account
// fails in seconds with one readable list instead of halfway through.
func (d *deployment) preflight(ctx context.Context, tpl proxmox.VMConfig) error {
	req := d.req
	who := "the API token"
	if cl, err := d.r.Clients.Cluster(ctx, req.Cluster); err == nil && cl.TokenID != "" {
		who = cl.TokenID
	}
	storage := req.Storage
	if storage == "" || req.LinkedClone {
		storage = volumeStorage(tpl.Get(tpl.BootDisk()))
	}
	d.step(0, "Preflight: cluster %s as %s, node %s, storage %s, bridge %s%s",
		req.Cluster, who, d.node, orDash(storage), orDash(req.Bridge), map[bool]string{true: ", pool " + req.Pool}[req.Pool != ""])

	var problems []string
	add := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }

	// Storage and bridges are per node: only check them on a usable node, so
	// a wrong node is reported once instead of as three problems.
	nodeOK := false
	nodes, err := d.c.Nodes(ctx)
	switch {
	case err != nil:
		add("cannot list nodes: %v", err)
	default:
		var online []string
		for _, n := range nodes {
			if n.Status == "" || n.Status == "online" {
				online = append(online, n.Node)
				nodeOK = nodeOK || n.Node == d.node
			}
		}
		if !nodeOK {
			add("node %s is not an online node of cluster %s (online: %s)", d.node, req.Cluster, orDash(strings.Join(online, ", ")))
		}
	}
	if nodeOK && req.Storage != "" && !req.LinkedClone {
		sts, err := d.c.Storages(ctx, d.node, "images")
		if err != nil {
			add("cannot list storages on %s: %v", d.node, err)
		} else {
			names := make([]string, 0, len(sts))
			for _, s := range sts {
				names = append(names, s.Storage)
			}
			if !slices.Contains(names, req.Storage) {
				add("storage %s is not available for VM disks on node %s (available: %s)", req.Storage, d.node,
					orDash(strings.Join(names, ", ")))
			}
		}
	}
	if nodeOK && req.Bridge != "" {
		nets, err := d.c.Networks(ctx, d.node, "any_bridge")
		if err != nil {
			add("cannot list bridges on %s: %v", d.node, err)
		} else {
			names := make([]string, 0, len(nets))
			for _, n := range nets {
				names = append(names, n.Iface)
			}
			if !slices.Contains(names, req.Bridge) {
				add("bridge %s does not exist on node %s (available: %s)", req.Bridge, d.node, orDash(strings.Join(names, ", ")))
			}
		}
	}
	if req.Pool != "" {
		pools, err := d.c.Pools(ctx)
		if err != nil {
			add("cannot list pools: %v", err)
		} else if !slices.ContainsFunc(pools, func(p proxmox.Pool) bool { return p.PoolID == req.Pool }) {
			add("pool %s does not exist", req.Pool)
		}
	}

	missing, warnings, err := d.checkPrivileges(ctx, tpl, storage)
	if err != nil {
		// Older PVE versions, or a token that may not read its own
		// permissions: the real API calls will still report what is missing.
		d.step(0, "Preflight: could not read the token's permissions (%v); continuing", err)
	}
	for _, m := range missing {
		add("%s lacks %s", who, m)
	}
	for _, w := range warnings {
		d.step(0, "Preflight warning: %s may lack %s", who, w)
	}
	if len(problems) > 0 {
		for _, p := range problems {
			d.step(0, "Preflight FAILED: %s", p)
		}
		return fmt.Errorf("preflight: %s", strings.Join(problems, "; "))
	}
	d.step(0, "Preflight passed")
	return nil
}

// privilegeRules lists what a deployment needs, as PVE checks it.
func (d *deployment) privilegeRules(tpl proxmox.VMConfig, storage string) []privRule {
	req := d.req
	vm := fmt.Sprintf("/vms/%d", d.vmid)
	rules := []privRule{
		{path: fmt.Sprintf("/vms/%d", req.TemplateVMID), any: []string{"VM.Clone"}, why: "clone the template", fatal: true},
		{path: vm, any: []string{"VM.Allocate"}, why: "create the VM", fatal: true},
		{path: vm, any: []string{"VM.Config.CPU"}, why: "set cores", fatal: true},
		{path: vm, any: []string{"VM.Config.Memory"}, why: "set memory", fatal: true},
		{path: vm, any: []string{"VM.Config.Network"}, why: "set the network", fatal: true},
		{path: vm, any: []string{"VM.Config.Options"}, why: "set tags and the agent option", fatal: true},
		{path: vm, any: []string{"VM.PowerMgmt"}, why: "start the VM", fatal: true},
		{path: vm, any: []string{"VM.GuestAgent.Unrestricted", "VM.Monitor"}, why: "run commands through the guest agent", fatal: true},
	}
	if req.DiskGB > 0 {
		rules = append(rules, privRule{path: vm, any: []string{"VM.Config.Disk"}, why: "resize the disk", fatal: true})
	}
	if tpl.HasCloudInit() || req.OS == OSLinux {
		rules = append(rules, privRule{path: vm, any: []string{"VM.Config.Cloudinit"}, why: "set cloud-init options", fatal: true})
	}
	if storage != "" {
		rules = append(rules, privRule{path: "/storage/" + storage, any: []string{"Datastore.AllocateSpace"},
			why: "allocate disks on " + storage, fatal: true})
	}
	if req.Bridge != "" {
		// SDN.Use is only enforced on PVE 8+, so a miss is a warning.
		rules = append(rules, privRule{path: "/sdn/zones/localnetwork/" + req.Bridge, any: []string{"SDN.Use"},
			why: "attach to " + req.Bridge})
	}
	return rules
}

// checkPrivileges evaluates privilegeRules against the token's effective
// permissions. Privileges on the new VM's path may also come from its pool.
func (d *deployment) checkPrivileges(ctx context.Context, tpl proxmox.VMConfig, storage string) (missing, warnings []string, err error) {
	cache := map[string]map[string]bool{}
	get := func(path string) (map[string]bool, error) {
		if p, ok := cache[path]; ok {
			return p, nil
		}
		p, err := d.c.Permissions(ctx, path)
		if err != nil {
			return nil, err
		}
		cache[path] = p
		return p, nil
	}
	vm := fmt.Sprintf("/vms/%d", d.vmid)
	for _, rule := range d.privilegeRules(tpl, storage) {
		privs, err := get(rule.path)
		if err != nil {
			return nil, nil, err
		}
		if rule.path == vm && d.req.Pool != "" {
			pool, perr := get("/pool/" + d.req.Pool)
			if perr == nil {
				merged := map[string]bool{}
				for k := range privs {
					merged[k] = true
				}
				for k := range pool {
					merged[k] = true
				}
				privs = merged
			}
		}
		if slices.ContainsFunc(rule.any, func(p string) bool { return privs[p] }) {
			continue
		}
		msg := fmt.Sprintf("%s on %s (to %s)", strings.Join(rule.any, " or "), rule.path, rule.why)
		if rule.fatal {
			missing = append(missing, msg)
		} else {
			warnings = append(warnings, msg)
		}
	}
	return missing, warnings, nil
}

// volumeStorage returns the storage of a PVE volume spec such as
// "local-lvm:base-9000-disk-0,size=10G".
func volumeStorage(spec string) string {
	vol, _, _ := strings.Cut(spec, ",")
	s, _, ok := strings.Cut(vol, ":")
	if !ok {
		return ""
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
