// SPDX-License-Identifier: Apache-2.0

'use strict';
'require form';
'require uci';
'require view';

function validateIfname(sectionId, value) {
	if (!/^[A-Za-z0-9_.:-]{1,15}$/.test(value || ''))
		return _('Use a Linux network device name containing at most 15 characters.');

	return true;
}

function validateLanPort(sectionId, value) {
	var parts, base, vlan, uplink;

	parts = String(value || '').split(':');
	if (!value || parts.length > 2)
		return _('Enter a LAN port name such as lan4, or a tagged VLAN entry such as lan2:45.');

	base = parts[0];
	vlan = parts.length > 1 ? parts[1] : null;

	if (!/^[A-Za-z0-9_.-]{1,15}$/.test(base))
		return _('Use a Linux network device name containing at most 15 characters.');

	if (vlan !== null) {
		if (!/^[0-9]+$/.test(vlan) || +vlan < 1 || +vlan > 4094)
			return _('VLAN ID must be between 1 and 4094.');

		if ((base + '.' + vlan).length > 15)
			return _('The VLAN subinterface name must contain at most 15 characters.');
	}

	uplink = this.section.formvalue(sectionId, 'uplink');
	if (uplink && base === uplink)
		return _('The LAN port and uplink must be different devices.');

	return true;
}

return view.extend({
	load: function() {
		return Promise.resolve();
	},

	render: function() {
		var m, s, o;

		m = new form.Map('iptv', _('IPTV'),
			_('Bind LAN ports to the operator IPTV VLAN. Plain port entries such as lan4 are removed from br-lan; tagged entries such as lan2:45 keep the parent port in br-lan and attach only the VLAN subinterface.'));

		s = m.section(form.NamedSection, 'config', 'iptv');
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Flag, 'enabled', _('Enable'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.DynamicList, 'lan_ports', _('IPTV LAN ports'),
			_('Each entry is dedicated to the set-top box. Use port:VLAN for a tagged subinterface while keeping the parent port on br-lan.'));
		o.rmempty = false;
		o.placeholder = 'lan4 / lan2:45';
		o.validate = validateLanPort;
		o.depends('enabled', '1');

		o = s.option(form.Value, 'uplink', _('Uplink device'),
			_('Network device carrying the operator VLANs, normally pon0.'));
		o.default = 'pon0';
		o.rmempty = false;
		o.validate = validateIfname;
		o.depends('enabled', '1');

		o = s.option(form.Value, 'service_vlan', _('Service VLAN'),
			_('Carries DHCP, authentication, video on demand and, when no separate multicast VLAN is set, multicast traffic.'));
		o.placeholder = '43';
		o.datatype = 'range(1,4094)';
		o.rmempty = false;
		o.depends('enabled', '1');

		o = s.option(form.Value, 'multicast_vlan', _('Multicast VLAN'),
			_('Optional. In separate multicast VLAN mode, only IPv4 multicast flows downstream from the multicast VLAN.'));
		o.placeholder = '40';
		o.datatype = 'range(1,4094)';
		o.rmempty = true;
		o.depends('enabled', '1');
		o.validate = function(sectionId, value) {
			var serviceVlan = this.section.formvalue(sectionId, 'service_vlan');

			if (value && value === serviceVlan)
				return _('Leave the multicast VLAN empty when both services use the same VLAN.');

			return true;
		};

		o = s.option(form.Value, 'igmp_vlan', _('IGMP upstream VLAN'),
			_('Optional. Leave empty to use the service VLAN; set it to the multicast VLAN to carry IGMP there, or to another VLAN ID for a dedicated IGMP VLAN.'));
		o.placeholder = _('Same as service VLAN');
		o.datatype = 'range(1,4094)';
		o.rmempty = true;
		o.depends('enabled', '1');

		return m.render();
	}
});
