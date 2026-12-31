## Test metrics

|               |   accuracy |   precision_macro |   precision_weighted |   recall_macro |   recall_weighted |   f1_macro |   f1_weighted |
|:--------------|-----------:|------------------:|---------------------:|---------------:|------------------:|-----------:|--------------:|
| plain_attack  |     0.0254 |            0.0051 |               0.0006 |         0.2000 |            0.0254 |     0.0099 |        0.0013 |
| plain_clean   |     0.9533 |            0.7412 |               0.9287 |         0.6315 |            0.9533 |     0.6689 |        0.9397 |
| zkp_attack    |     0.8704 |            0.6409 |               0.9527 |         0.8489 |            0.8704 |     0.6598 |        0.9030 |
| zkp_clean     |     0.9537 |            0.7361 |               0.9289 |         0.6334 |            0.9537 |     0.6688 |        0.9401 |
| zkp_ot_attack |     0.8794 |            0.6709 |               0.9493 |         0.8359 |            0.8794 |     0.7063 |        0.9069 |
| zkp_ot_clean  |     0.9547 |            0.9045 |               0.9559 |         0.6883 |            0.9547 |     0.6989 |        0.9424 |

## Per-class recall

|               |      N |      S |      V |      F |      Q |
|:--------------|-------:|-------:|-------:|-------:|-------:|
| plain_attack  | 0.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 |
| plain_clean   | 0.9977 | 0.0000 | 0.8446 | 0.3765 | 0.9384 |
| zkp_attack    | 0.8726 | 0.7482 | 0.8163 | 0.8704 | 0.9372 |
| zkp_clean     | 0.9974 | 0.0000 | 0.8536 | 0.3765 | 0.9397 |
| zkp_ot_attack | 0.8790 | 0.7554 | 0.8874 | 0.7222 | 0.9353 |
| zkp_ot_clean  | 0.9964 | 0.0108 | 0.8460 | 0.6481 | 0.9403 |

## Per-class F1

|               |      N |      S |      V |      F |      Q |
|:--------------|-------:|-------:|-------:|-------:|-------:|
| plain_attack  | 0.0000 | 0.0495 | 0.0000 | 0.0000 | 0.0000 |
| plain_clean   | 0.9742 | 0.0000 | 0.8891 | 0.5169 | 0.9642 |
| zkp_attack    | 0.9254 | 0.3477 | 0.8482 | 0.2168 | 0.9611 |
| zkp_clean     | 0.9745 | 0.0000 | 0.8918 | 0.5126 | 0.9649 |
| zkp_ot_attack | 0.9288 | 0.2915 | 0.8572 | 0.4947 | 0.9592 |
| zkp_ot_clean  | 0.9755 | 0.0214 | 0.8899 | 0.6422 | 0.9655 |

## Overhead (means)

|               |   prove s/client |   verify s/client |   proof KB/client |   secure agg s/round |   OT s/client |   OT KB/client |   total s/round |   fraction clipped |
|:--------------|-----------------:|------------------:|------------------:|---------------------:|--------------:|---------------:|----------------:|-------------------:|
| plain_attack  |            0.000 |             0.000 |             0.000 |                0.000 |         0.000 |          0.000 |           0.486 |              0.000 |
| plain_clean   |            0.000 |             0.000 |             0.000 |                0.000 |         0.000 |          0.000 |           0.440 |              0.000 |
| zkp_attack    |            2.320 |             2.952 |           575.456 |                0.316 |         0.000 |          0.000 |          25.368 |              0.000 |
| zkp_clean     |            2.411 |             3.091 |           575.456 |                0.383 |         0.000 |          0.000 |          28.387 |              0.000 |
| zkp_ot_attack |            2.310 |             2.959 |           575.456 |                0.327 |         0.012 |        748.224 |          25.576 |              0.000 |
| zkp_ot_clean  |            2.575 |             3.273 |           575.456 |                0.410 |         0.013 |        748.224 |          30.470 |              0.000 |

## Malicious update rejection

| experiment    | attack                        |   submitted |   rejected |   rejection rate |
|:--------------|:------------------------------|------------:|-----------:|-----------------:|
| plain_attack  | boosted                       |           4 |          0 |             0.00 |
| plain_attack  | over_norm                     |           4 |          0 |             0.00 |
| plain_attack  | tampered                      |           4 |          0 |             0.00 |
| plain_attack  | replayed                      |           4 |          0 |             0.00 |
| plain_attack  | sign_flip                     |           4 |          0 |             0.00 |
| plain_attack  | ALL INVALID (excl. sign_flip) |          16 |          0 |             0.00 |
| zkp_attack    | boosted                       |           4 |          4 |             1.00 |
| zkp_attack    | over_norm                     |           4 |          4 |             1.00 |
| zkp_attack    | tampered                      |           4 |          4 |             1.00 |
| zkp_attack    | replayed                      |           4 |          4 |             1.00 |
| zkp_attack    | sign_flip                     |           4 |          0 |             0.00 |
| zkp_attack    | ALL INVALID (excl. sign_flip) |          16 |         16 |             1.00 |
| zkp_ot_attack | boosted                       |           4 |          4 |             1.00 |
| zkp_ot_attack | over_norm                     |           4 |          4 |             1.00 |
| zkp_ot_attack | tampered                      |           4 |          4 |             1.00 |
| zkp_ot_attack | replayed                      |           4 |          4 |             1.00 |
| zkp_ot_attack | sign_flip                     |           4 |          0 |             0.00 |
| zkp_ot_attack | ALL INVALID (excl. sign_flip) |          16 |         16 |             1.00 |

Honest updates wrongly rejected by ZKP: 0 of 360
