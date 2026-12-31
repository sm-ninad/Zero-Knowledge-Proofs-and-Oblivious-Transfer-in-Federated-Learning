
import torch.nn as nn


def block(c_in, c_out, kernel):
    # GroupNorm instead of BatchNorm: BatchNorm running statistics differ a lot
    # between non-IID clients and average badly in FedAvg.
    return nn.Sequential(
        nn.Conv1d(c_in, c_out, kernel, padding=kernel // 2),
        nn.GroupNorm(8, c_out),
        nn.ReLU(),
        nn.MaxPool1d(2),
    )


class ECGNet(nn.Module):
    def __init__(self, n_classes=5):
        super().__init__()
        self.features = nn.Sequential(block(1, 32, 7), block(32, 64, 5), block(64, 128, 3))
        self.head = nn.Sequential(
            nn.AdaptiveAvgPool1d(8),
            nn.Flatten(),
            nn.Linear(128 * 8, 64),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(64, n_classes),
        )

    def forward(self, x):
        return self.head(self.features(x))
