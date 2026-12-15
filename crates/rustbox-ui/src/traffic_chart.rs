//! Tx/Rx sparkline renderer built on egui plots.

use eframe::egui;
use egui_plot::{Line, Plot, PlotPoints};

use crate::history::TrafficHistory;
use crate::model::format_rate;

/// Draw the Rx/Tx sparkline plus current and peak labels.
pub fn traffic_sparkline(ui: &mut egui::Ui, name: &str, history: &TrafficHistory) {
    let rx = history.rx();
    let tx = history.tx();
    let (current_rx, current_tx) = history
        .rx()
        .last()
        .zip(history.tx().last())
        .map(|(rx, tx)| (*rx as u64, *tx as u64))
        .unwrap_or((0, 0));

    ui.horizontal(|ui| {
        ui.strong(name);
        ui.label(format!(
            "Rx {} (peak {})",
            format_rate(current_rx),
            format_rate(history.peak_rx())
        ));
        ui.separator();
        ui.label(format!(
            "Tx {} (peak {})",
            format_rate(current_tx),
            format_rate(history.peak_tx())
        ));
        ui.separator();
        ui.label(format!("{} samples", history.len()));
    });

    if history.is_empty() {
        ui.label("Waiting for traffic samples...");
        return;
    }

    Plot::new(egui::Id::unique(format!("traffic-{name}")))
        .height(90.0)
        .legend(egui_plot::Legend::default())
        .label_formatter(|pos| {
            use egui_plot::HoverPosition;
            match pos {
                HoverPosition::NearDataPoint {
                    plot_name,
                    position,
                    ..
                } => Some(format!("{plot_name}: {}", format_rate(position.y as u64))),
                HoverPosition::Elsewhere { position } => {
                    Some(format!("x = {} bps", format_rate(position.y as u64)))
                }
            }
        })
        .show(ui, |plot_ui| {
            plot_ui.line(Line::new(
                "Rx",
                PlotPoints::from_iter(
                    rx.iter()
                        .enumerate()
                        .map(|(index, value)| [index as f64, *value as f64]),
                ),
            ));
            plot_ui.line(Line::new(
                "Tx",
                PlotPoints::from_iter(
                    tx.iter()
                        .enumerate()
                        .map(|(index, value)| [index as f64, *value as f64]),
                ),
            ));
        });
}
