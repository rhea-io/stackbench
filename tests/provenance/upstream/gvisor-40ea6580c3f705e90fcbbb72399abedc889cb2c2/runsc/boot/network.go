	// Setup fdbased or XDP links.
	fdOffset := 0
	if len(args.FDBasedLinks) > 0 {
		// Choose a dispatch mode.
		// Testing has shown that RecvMMsg is the fastest. Attempts to use
		// the PacketMMap dispatcher have failed to result in higher throughput.
		dispatchMode := fdbased.RecvMMsg

		for _, link := range args.FDBasedLinks {
			linkEP, err := fdbased.New(&fdbased.Options{
				FDs:                  FDs,
				MTU:                  uint32(link.MTU),
				EthernetHeader:       mac != "" && !link.IsProxy,
				Address:              mac,
				PacketDispatchMode:   dispatchMode,
				GSOMaxSize:           link.GSOMaxSize,
				GVisorGSOEnabled:     link.GVisorGSOEnabled,
				TXChecksumOffload:    link.TXChecksumOffload,
				RXChecksumOffload:    link.RXChecksumOffload,
				GRO:                  link.GVisorGRO,
				ProcessorsPerChannel: link.ProcessorsPerChannel,
				IsPacketSocket:       link.IsPacket,
				PreConfigured:        link.PreConfigured,
			})
			var qDisc stack.QueueingDiscipline
			switch link.QDisc {
			case config.QDiscNone:
			case config.QDiscFIFO:
				log.Infof("Enabling FIFO QDisc on %q", link.Name)
				qDisc = fifo.New(linkEP, gomaxprocs.Base(), 1000)
			case config.QDiscTBF:
				log.Infof("Enabling TBF QDisc on %q rate=%d burst=%d", link.Name, link.TBFRate, link.TBFBurst)
				var err error
				qDisc, err = tbf.New(linkEP, n.Stack.Clock(), link.TBFRate, link.TBFBurst, 1000)
				if err != nil {
					return fmt.Errorf("creating TBF qdisc for %q: %w", link.Name, err)
				}
			}

			log.Infof("Enabling interface %q with id %d on addresses %+v (%v) w/ %d channels", link.Name, nicID, link.Addresses, mac, link.NumChannels)
			opts := stack.NICOptions{
				Name:                             link.Name,
				Multicast:                        link.Multicast,
				QDisc:                            qDisc,
				DeliverLinkPackets:               true,
				AllowExternalIPv4LoopbackTraffic: link.IsProxy && args.AllowExternalLoopbackTraffic,
			}
