// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/zyvorai/rivora/internal/config"
	"github.com/zyvorai/rivora/internal/dataplane"
	"github.com/zyvorai/rivora/internal/outlier"
)

// watchOutliers runs passive outlier detection until ctx ends.
func watchOutliers(ctx context.Context, logger *slog.Logger, cfg config.OutlierDetection, plane *dataplane.Dataplane, changed func()) {
	detector := outlier.New(cfg)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			ejected, restored := detector.Observe(now, plane.OutlierCounts(), plane)
			for _, id := range ejected {
				logger.Warn("backend ejected: its connections are failing", "backend", id)
			}
			for _, id := range restored {
				logger.Info("backend ejection ended", "backend", id)
			}
			if len(ejected)+len(restored) > 0 {
				changed()
			}
		}
	}
}
