import tensorflow as tf
from tensorflow.keras import layers, models

def build_compact_mobilenet(input_shape, num_outputs=1):
    inp = layers.Input(shape=(input_shape,))
    x = layers.Reshape((input_shape,1))(inp)
    x = layers.Conv1D(32, kernel_size=3, padding='same', activation='relu')(x)
    x = layers.SeparableConv1D(64, kernel_size=3, padding='same', activation='relu')(x)
    x = layers.GlobalAveragePooling1D()(x)
    x = layers.Dense(64, activation='relu')(x)
    x = layers.Dropout(0.2)(x)
    out = layers.Dense(num_outputs, activation='sigmoid')(x)
    model = models.Model(inp, out)
    model.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])
    return model
